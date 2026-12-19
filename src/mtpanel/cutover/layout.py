"""Split a legacy single-file ``telemt.toml`` into the managed layout (design 12.3 step 3.3). Pure.

The managed layout of design 10.3 / 1.4 keeps two files on the node:

``/etc/telemt/telemt.toml`` (root-owned, read-only for telemt, written by the panel only)
    everything of the legacy file EXCEPT the eight ``[access.*]`` tables the telemt API writes,
    with ``include = "access/access.toml"`` as the very first line (no comment: telemt takes the
    rest of that line as the path), and ``[server.api]`` set for the new panel. Plain top-level
    keys that sit before the first table of the legacy file (``show_link = []``) stay ABOVE the
    include line: telemt expands ``include`` as text, so a root key written after it would land in
    the last table of ``access.toml``. TOML allows root keys before any table, so the result is
    ``<root keys>`` + ``include`` line + the tables, and the include line is the first line only
    when the legacy file had no such key.
``/etc/telemt/access/access.toml`` (telemt-owned, written by the telemt API)
    the eight tables ``[access.users]``, ``user_enabled``, ``user_expirations``, ``user_ad_tags``,
    ``user_max_tcp_conns``, ``user_data_quota``, ``user_rate_limits`` and ``user_max_unique_ips``.
    A table the legacy file did not have is declared empty, because a mutation of an undeclared
    table is ``500`` and one spanning declared and undeclared tables is ``409`` (research doc).

:func:`plan_layout` cuts the legacy TEXT at the table headers found by the position-accurate
scanner of :mod:`mtpanel.shadow.patch`, so every comment, the order and the quoting of the root
file are preserved and the moved tables keep their comments. The ``[server.api]`` edit is done in
place the same way. The result is then VERIFIED: both files are parsed again and their merge must
equal the parsed legacy file plus exactly the intended API changes. A scanner bug therefore ends
in a :class:`LayoutError`, never in a wrong config on a production node.

Refused (with a message that says what to fix by hand): invalid TOML, a file that already has an
``include`` (a managed layout), ``access`` written as an inline table, with dotted keys or as an
array of tables, one of the eight tables written inline inside ``[access]``, ``[server.api]``
written inline or with dotted keys, both ``[server.api]`` and its alias ``[server.admin_api]``, a
top-level key before the first table that is a dotted key or has an inline table as its value.

Not moved on purpose: ``[access.user_source_deny]`` (telemt does not expose it through the API,
the API never writes it and it is not hot-reloaded) and the scalar ``[access]`` keys such as
``user_max_tcp_conns_global_each``. They stay in the root file; a warning names them.

Secrets: the text holds every user secret and perhaps ``auth_header``. No message of this module
quotes a value of the file; messages name only keys and counts.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

import tomlkit
from tomlkit.exceptions import TOMLKitError

from mtpanel.shadow.patch import MAX_CONFIG_BYTES, _Block, _ScanError, _Scanner

__all__ = [
    "ACCESS_TABLES",
    "INCLUDE_LINE",
    "ApiSettings",
    "LayoutError",
    "LayoutResult",
    "plan_layout",
    "replace_access_tables",
    "split_legacy",
]

#: The eight tables the telemt API writes (design 10.3). Order = order in ``access.toml``.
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

#: The first line of the root file, exactly (design 10.3: no comment, no spaces to spare).
INCLUDE_LINE: Final = 'include = "access/access.toml"'

_BOM: Final = "﻿"
_TELEMT_SECTIONS: Final = frozenset(
    {
        "general",
        "server",
        "censorship",
        "access",
        "network",
        "timeouts",
        "upstreams",
        "dc_overrides",
    }
)
_COMMENT_RE: Final = re.compile(r"[ \t]*#")
#: Keys whose string value is a filesystem path; checked for the new working directory.
_PATH_KEY_RE: Final = re.compile(r"(?:_dir|_path|_file|_cache)$")
_DATA_DIR: Final = "/var/lib/telemt"
_SAFE_PATH_PREFIXES: Final = (_DATA_DIR, "/etc/telemt")


class LayoutError(ValueError):
    """The file cannot be split safely. The message never contains a value of the file."""


@dataclass(frozen=True, slots=True)
class ApiSettings:
    """What ``[server.api]`` must say after the cutover (the new panel talks to it)."""

    auth_header: str = field(repr=False)
    hub_awg_ip: str
    port: int = 9091
    #: Rebind the API to ``0.0.0.0:<port>`` (the old default) for a node whose API is not reachable
    #: from the panel today. By default the node's existing ``listen`` (typically its tunnel
    #: address) is kept; its address (when it is a specific IPv4) joins the whitelist, because the
    #: script's own health check connects to it from the node itself.
    rebind_listen: bool = False


@dataclass(frozen=True, slots=True)
class LayoutResult:
    """The two files plus a human-readable account of what was done.

    ``users`` is the number of ``[access.users]`` entries that moved. ``warnings`` and ``changes``
    never contain a value of the file.
    """

    root_text: str
    access_text: str
    users: int
    changes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    #: The address the script's health check connects to (``127.0.0.1`` unless the API listens on
    #: one specific address and the listen address is kept).
    api_host: str = "127.0.0.1"


def _parse(text: str, what: str) -> dict[str, Any]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LayoutError(f"{what} is not valid TOML: {exc}") from None
    try:
        tomlkit.parse(text)
    except TOMLKitError as exc:
        raise LayoutError(
            f"{what} is valid TOML but the tomlkit parser (used by the old panel) rejects it: "
            + type(exc).__name__
        ) from None
    return data


def _scan(text: str) -> list[_Block]:
    try:
        return _Scanner(text).scan()
    except _ScanError as exc:
        raise LayoutError(f"cannot analyse the layout of the file ({exc})") from None


def _as_table(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise LayoutError(f"{name} must be a table")
    return value


# ---------------------------------------------------------------------------
# Cutting the access tables out of the text
# ---------------------------------------------------------------------------


def _attached_start(text: str, start: int) -> int:
    """``start`` moved up over the comment lines directly above a header (no blank line between)."""
    pos = start
    while pos > 0:
        prev_end = pos - 1  # the "\n" that ends the previous line
        prev_start = text.rfind("\n", 0, prev_end) + 1
        if not _COMMENT_RE.match(text, prev_start, prev_end):
            break
        pos = prev_start
    return pos


def _check_access_shapes(blocks: Sequence[_Block]) -> None:
    for block in blocks:
        if block.kind == "aot" and block.path[:1] == ("access",):
            raise LayoutError(
                "[[access...]] (an array of tables) is not a telemt layout; fix it by hand first"
            )
        if len(block.path) > 1:
            continue  # keys inside [access.users] etc. are plain entries
        for kv in block.kvs:
            full = block.path + kv.path
            if full[:1] != ("access",):
                continue
            if len(full) == 1:
                raise LayoutError(
                    "`access` is written as an inline table; rewrite it as [access.users] etc."
                )
            if not block.path:
                raise LayoutError(
                    "`access` is written with dotted keys at the top of the file; "
                    "rewrite it as [access] / [access.users] etc."
                )
            if full[1] in ACCESS_TABLES:
                raise LayoutError(
                    f"access.{full[1]} is written as an inline table or with dotted keys; "
                    f"rewrite it as a regular [access.{full[1]}] table first"
                )


def _cut_access(
    text: str, blocks: Sequence[_Block]
) -> tuple[str, dict[str, list[str]], int | None]:
    """``(root without the access tables, table -> pieces in file order, first cut position)``.

    The position is an offset into the returned root text (where the first table used to be),
    ``None`` when the file had none of the eight tables.
    """
    spans: list[tuple[int, int, str]] = []
    n = len(text)
    for i, block in enumerate(blocks):
        if block.kind != "table" or block.path[:1] != ("access",):
            continue
        if len(block.path) < 2 or block.path[1] not in ACCESS_TABLES:
            continue
        start = _attached_start(text, block.start)
        end = n
        for later in blocks[i + 1 :]:
            end = _attached_start(text, later.start)
            break
        # the comment lines attached to the NEXT header belong to it, but never cut into a
        # block that precedes ours
        start = max(start, blocks[i - 1].header_end if i > 0 else 0)
        spans.append((start, end, block.path[1]))
    pieces: dict[str, list[str]] = {name: [] for name in ACCESS_TABLES}
    root_parts: list[str] = []
    cursor = 0
    for start, end, name in spans:
        root_parts.append(text[cursor:start])
        piece = text[start:end]
        if not piece.endswith("\n"):
            piece += "\n"
        pieces[name].append(piece)
        cursor = end
    first_pos = len(root_parts[0]) if spans else None
    root_parts.append(text[cursor:])
    return "".join(root_parts), pieces, first_pos


def _split_root_keys(root: str) -> tuple[str, str]:
    """``(root keys, the rest)``: the text up to the end of the last top-level key, and the rest.

    The first part is empty when the file has no key before its first table (comments do not
    count). Only plain ``key = value`` statements may sit there: a dotted key or an inline table
    is refused, because the generated file is verified by the textual expansion of ``include``
    and those shapes are not worth a rule of their own (they never occur in the nodes' files).
    """
    first = _scan(root)[0]
    if not first.kvs:
        return "", root
    for kv in first.kvs:
        name = ".".join(kv.path)
        if len(kv.path) > 1:
            raise LayoutError(
                f"the top-level key `{name}` (before the first [table]) is a dotted key; "
                "rewrite it as a plain `key = value` or move it into a [table] first"
            )
        if root[kv.value_start : kv.value_end].startswith("{"):
            raise LayoutError(
                f"the top-level key `{name}` (before the first [table]) is an inline table; "
                "move it into a regular [table] first"
            )
    split = first.kvs[-1].line_end
    return root[:split], root[split:]


def _access_text(pieces: Mapping[str, Sequence[str]]) -> str:
    out: list[str] = []
    for name in ACCESS_TABLES:
        chunk = pieces[name]
        if chunk:
            out.append("".join(chunk).rstrip("\n") + "\n")
        else:
            out.append(f"[access.{name}]\n")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# [server.api]
# ---------------------------------------------------------------------------


def _quote(value: str) -> str:
    """A TOML basic string for a validated value (printable ASCII without quote or backslash)."""
    if not all(0x20 <= ord(c) <= 0x7E for c in value) or '"' in value or "\\" in value:
        raise LayoutError("a value for the API table has a character that cannot be written")
    return f'"{value}"'


def _require_plain(blocks: Sequence[_Block], path: tuple[str, ...], label: str) -> None:
    for block in blocks:
        if block.path[: len(path)] == path:
            continue
        for kv in block.kvs:
            full = block.path + kv.path
            if full == path[: len(full)] or full[: len(path)] == path:
                raise LayoutError(
                    f"{label} is written as an inline table or with dotted keys; "
                    f"rewrite it as a regular [{'.'.join(path)}] table first"
                )


def _hub_cidr(value: str) -> str:
    try:
        ip = ipaddress.IPv4Address(value.strip())
    except (ValueError, AttributeError):
        raise LayoutError("hub_awg_ip is not an IPv4 address") from None
    if ip.is_unspecified or ip.is_multicast or (ip.is_loopback and str(ip) != "127.0.0.1"):
        raise LayoutError("hub_awg_ip must be the panel's tunnel address or 127.0.0.1")
    return f"{ip}/32"


def _split_listen(value: Any, port: int) -> tuple[str, str]:
    """``(host, health host)`` of a kept ``listen = "HOST:PORT"``; refuses anything else."""
    if not isinstance(value, str) or ":" not in value:
        raise LayoutError(
            'keeping the API listen address needs `listen = "HOST:PORT"` in [server.api] '
            "(or give --rebind-api-listen to bind the API to 0.0.0.0)"
        )
    host, _, port_text = value.rpartition(":")
    if port_text != str(port):
        raise LayoutError(
            "the API listen port of the file is not the node's API port registered in the panel "
            "(fix --api-port, or give --rebind-api-listen)"
        )
    if host == "[::]":
        return host, "127.0.0.1"
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        raise LayoutError(
            "the API listen host must be an IPv4 address or [::] (or give --rebind-api-listen)"
        ) from None
    if ip.is_unspecified or ip.is_loopback:
        return host, "127.0.0.1"
    if ip.is_multicast:
        raise LayoutError("the API listen host must not be a multicast address")
    return host, host


@dataclass(slots=True)
class _Edit:
    start: int
    end: int
    text: str
    order: int


def _apply(text: str, edits: Sequence[_Edit]) -> str:
    out = text
    for e in sorted(edits, key=lambda e: (e.start, e.order), reverse=True):
        out = out[: e.start] + e.text + out[e.end :]
    return out


def _patch_api(
    root: str, data: dict[str, Any], api: ApiSettings, changes: list[str], warnings: list[str]
) -> tuple[str, str, dict[str, Any], str]:
    """``(new root text, the key used, the intended [server.<key>] values, health host)``."""
    server = _as_table(data.get("server", {}), "server")
    if "api" in server and "admin_api" in server:
        raise LayoutError(
            "both [server.api] and its legacy alias [server.admin_api] are present; "
            "remove one of them by hand"
        )
    key = "admin_api" if "admin_api" in server else "api"
    table = _as_table(server.get(key, {}), f"server.{key}")
    label = f"[server.{key}]"
    if not isinstance(api.port, int) or isinstance(api.port, bool) or not 1 <= api.port <= 65535:
        raise LayoutError("api port must be 1..65535")
    hub = _hub_cidr(api.hub_awg_ip)
    listen = f"0.0.0.0:{api.port}"
    health_host = "127.0.0.1"
    allowed = [hub, "127.0.0.1/32"]
    if not api.rebind_listen:
        listen_host, health_host = _split_listen(table.get("listen"), api.port)
        listen = str(table["listen"])
        if health_host != "127.0.0.1":
            allowed.append(f"{listen_host}/32")
    if f"{health_host}/32" not in allowed:  # the cutover health check connects from this address
        raise LayoutError("internal error: the health check address is not in the whitelist")
    wanted: dict[str, Any] = {
        "enabled": True,
        "listen": listen,
        "whitelist": list(dict.fromkeys(allowed)),
        "auth_header": api.auth_header,
        "read_only": False,
    }
    blocks = _scan(root)
    _require_plain(blocks, ("server", key), label)
    block = next((b for b in blocks if b.kind == "table" and b.path == ("server", key)), None)

    old_wl = table.get("whitelist")
    if isinstance(old_wl, list) and any(
        isinstance(e, str) and e not in wanted["whitelist"] for e in old_wl
    ):
        dropped = sum(1 for e in old_wl if e not in wanted["whitelist"])
        warnings.append(
            f"{label}.whitelist had {dropped} other entr{'y' if dropped == 1 else 'ies'}: "
            "replaced by the hub and 127.0.0.1 only (nothing else may call the API)"
        )
    if table.get("read_only") is True:
        warnings.append(f"{label}.read_only was true: set to false (the panel writes users)")
    if "listen" in table and table["listen"] != wanted["listen"]:
        warnings.append(f"{label}.listen changed to the node's API port on 0.0.0.0")
    old_auth = table.get("auth_header")
    if isinstance(old_auth, str) and old_auth and old_auth != api.auth_header:
        warnings.append(
            f"{label}.auth_header of the node differs from the key given for the panel: it is "
            "REPLACED (the panel must hold the key that goes into the script)"
        )

    edits: list[_Edit] = []
    order = 0
    new_lines: list[str] = []
    for name, value in wanted.items():
        text_value = (
            _quote(value)
            if isinstance(value, str)
            else ("true" if value is True else "false")
            if isinstance(value, bool)
            else "[" + ", ".join(_quote(v) for v in value) + "]"
        )
        kv = block.find(name) if block is not None else None
        if kv is None:
            new_lines.append(f"{name} = {text_value}")
            changes.append(f"{label}.{name}: added")
        elif table.get(name) != value:
            order += 1
            edits.append(_Edit(kv.value_start, kv.value_end, text_value, order))
            changes.append(f"{label}.{name}: changed")
    if block is None:
        sep = "" if root.endswith("\n\n") or not root.strip() else "\n"
        if root and not root.endswith("\n"):
            sep = "\n" + sep
        appended = sep + f"[server.{key}]\n" + "".join(line + "\n" for line in new_lines)
        return root + appended, key, wanted, health_host
    if new_lines:
        order += 1
        pos = block.insert_pos
        edits.append(_Edit(pos, pos, "".join(line + "\n" for line in new_lines), order))
    return _apply(root, edits), key, wanted, health_host


# ---------------------------------------------------------------------------
# Verification and warnings
# ---------------------------------------------------------------------------


def _merge(access_data: dict[str, Any], root_data: dict[str, Any]) -> dict[str, Any]:
    """What telemt sees: the root file with the include merged in (tables do not overlap)."""
    merged: dict[str, Any] = {k: v for k, v in root_data.items() if k != "include"}
    inc = access_data.get("access", {})
    cur = merged.get("access")
    if cur is None:
        merged["access"] = dict(inc)
    else:
        both = set(cur) & set(inc)
        if both:
            raise LayoutError("internal error: the root file still holds an access table")
        merged["access"] = {**inc, **cur}
    return merged


def _walk_paths(node: Any, trail: tuple[str, ...]) -> list[tuple[tuple[str, ...], str]]:
    found: list[tuple[tuple[str, ...], str]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if trail == () and key == "access":
                continue
            found += _walk_paths(value, (*trail, str(key)))
    elif isinstance(node, list):
        for item in node:
            found += _walk_paths(item, trail)
    elif isinstance(node, str) and trail and _PATH_KEY_RE.search(trail[-1]):
        found.append((trail, node))
    return found


def _path_warnings(data: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for trail, value in _walk_paths(data, ()):
        name = ".".join(trail)
        if value.startswith("/"):
            if not value.startswith(_SAFE_PATH_PREFIXES):
                out.append(
                    f"{name} is an absolute path outside /var/lib/telemt and /etc/telemt: telemt "
                    "will run as user telemt there; make it writable for that user and pass it "
                    "with --read-write-path"
                )
        elif value:
            out.append(
                f"{name} is a relative path: it now resolves against /var/lib/telemt (the new "
                "WorkingDirectory); data in the old working directory is not moved"
            )
    return out


def _verify(
    legacy: dict[str, Any],
    root_text: str,
    access_text: str,
    api: tuple[str, dict[str, Any]] | None,
) -> None:
    root_data = _parse(root_text, "the generated root file")
    access_data = _parse(access_text, "the generated access file")
    lines = root_text.split("\n")
    if lines.count(INCLUDE_LINE) != 1 or root_data.get("include") != "access/access.toml":
        raise LayoutError("internal error: the include line is missing or repeated")
    at = lines.index(INCLUDE_LINE)
    before = "\n".join(lines[:at])
    if any(block.kind != "root" for block in _scan(before)):
        raise LayoutError("internal error: a table header stands above the include line")
    if "include" in access_data:
        raise LayoutError("internal error: the access file has an include")
    acc = access_data.get("access")
    if not isinstance(acc, dict) or set(acc) != set(ACCESS_TABLES):
        raise LayoutError("internal error: the access file does not declare exactly 8 tables")
    root_acc = root_data.get("access", {})
    if isinstance(root_acc, dict) and set(root_acc) & set(ACCESS_TABLES):
        raise LayoutError("internal error: an access table stayed in the root file")
    expected = dict(legacy)
    leg_acc = dict(expected.get("access", {}))
    expected["access"] = {name: leg_acc.pop(name, {}) for name in ACCESS_TABLES} | leg_acc
    if api is not None:
        key, wanted = api
        server = dict(expected.get("server", {}))
        server[key] = {**server.get(key, {}), **wanted}
        expected["server"] = server
    actual = _merge(access_data, root_data)
    if actual != expected:
        raise LayoutError(
            "internal error: the split files do not merge back to the legacy file "
            "(refusing to produce them)"
        )
    # telemt expands `include` as TEXT at the include line (docs/design/research/telemt-api.md):
    # the keys above it stay at the root, the access tables follow, then the rest of the root file
    tail = "\n".join(lines[at + 1 :])
    expanded = _parse(
        (before + "\n" if at else "") + access_text + "\n" + tail, "the expanded config"
    )
    if expanded != actual:
        raise LayoutError(
            "internal error: telemt's textual expansion of the include differs from the legacy "
            "file (refusing to produce the files)"
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def plan_layout(text: str, *, api: ApiSettings | None = None) -> LayoutResult:
    """Split ``text`` (a legacy ``telemt.toml``); see the module docstring.

    With ``api`` the root file's ``[server.api]`` is set for the new panel. Without it only the
    split and the ``include`` line are done (used by the round-trip properties).
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise LayoutError("the file is larger than 8 MiB (telemt refuses such files)")
    changes: list[str] = []
    warnings: list[str] = []
    body = text
    if body.startswith(_BOM):
        body = body[len(_BOM) :]
        changes.append("the UTF-8 byte order mark was dropped")
    if "\r" in body:
        body = body.replace("\r\n", "\n")
        if "\r" in body:
            raise LayoutError("the file has a lone carriage return; fix the line endings first")
        changes.append("CRLF line endings were converted to LF")
    legacy = _parse(body, "the file")
    if "include" in legacy:
        raise LayoutError(
            "the file already has an `include` line: this is a managed layout, not a legacy node"
        )
    if not _TELEMT_SECTIONS & legacy.keys():
        raise LayoutError(
            "the file does not look like a telemt config (none of "
            + ", ".join(f"[{s}]" for s in sorted(_TELEMT_SECTIONS))
            + " is present)"
        )
    blocks = _scan(body)
    _check_access_shapes(blocks)
    if "access" in legacy:
        _as_table(legacy["access"], "access")
        for name in ACCESS_TABLES:
            if name in legacy["access"]:
                _as_table(legacy["access"][name], f"access.{name}")
    users_table = legacy.get("access", {}).get("users", {})
    root, pieces, _ = _cut_access(body, blocks)
    access = _access_text(pieces)
    moved = [name for name in ACCESS_TABLES if pieces[name]]
    absent = [name for name in ACCESS_TABLES if not pieces[name]]
    changes.append("moved to access/access.toml: " + (", ".join(moved) or "nothing"))
    if absent:
        changes.append("declared empty in access/access.toml: " + ", ".join(absent))
    if "user_source_deny" in legacy.get("access", {}):
        warnings.append(
            "[access.user_source_deny] stays in the root file: telemt does not expose it "
            "through the API and the panel never changes it"
        )
    scalar = sorted(
        k for k in legacy.get("access", {}) if k not in ACCESS_TABLES and k != "user_source_deny"
    )
    if scalar:
        warnings.append("[access] keys that stay in the root file: " + ", ".join(scalar))

    api_plan: tuple[str, dict[str, Any]] | None = None
    api_host = "127.0.0.1"
    if root and not root.endswith("\n"):
        root += "\n"
    if api is not None:
        root, key, wanted, api_host = _patch_api(root, legacy, api, changes, warnings)
        api_plan = (key, wanted)
    head, tail = _split_root_keys(root)
    if head:
        # root keys stay above the include line (see the module docstring); verbatim
        root_text = head + INCLUDE_LINE + "\n" + tail
        count = len(_scan(head)[0].kvs)
        changes.append(
            f"{count} top-level key{'' if count == 1 else 's'} before the first table stay "
            "above the include line"
        )
    else:
        # the include line is first; no blank line needed after it
        root_text = INCLUDE_LINE + "\n" + root.lstrip("\n")
    warnings += _path_warnings(legacy)
    _verify(legacy, root_text, access, api_plan)
    return LayoutResult(
        root_text=root_text,
        access_text=access,
        users=len(users_table) if isinstance(users_table, dict) else 0,
        changes=changes,
        warnings=warnings,
        api_host=api_host,
    )


def split_legacy(text: str, *, api: ApiSettings | None = None) -> tuple[str, str]:
    """``(root_text, access_text)`` of :func:`plan_layout`."""
    result = plan_layout(text, api=api)
    return result.root_text, result.access_text


def replace_access_tables(legacy_text: str, access_text: str) -> str:
    """``legacy_text`` with its eight access tables replaced by those of ``access_text``.

    Used by the rollback (design 12.4 step 3): ``legacy_text`` is the node's
    ``/etc/telemt.toml.legacy`` and ``access_text`` the ``[access.*]`` tables exported from the
    database. The new tables take the place of the first old one (or go to the end of the file),
    every other byte of ``legacy_text`` stays, tables missing from ``access_text`` end up absent
    (the panel cleared them), and ``[access.user_source_deny]`` and the scalar ``[access]`` keys
    are kept. BOM and CRLF line endings of ``legacy_text`` are kept. The result is verified by
    parsing: it must equal the old data with only the eight tables replaced.
    """
    if not isinstance(legacy_text, str) or not isinstance(access_text, str):
        raise TypeError("both texts must be str")
    if len(legacy_text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise LayoutError("the file is larger than 8 MiB (telemt refuses such files)")
    bom = _BOM if legacy_text.startswith(_BOM) else ""
    body = legacy_text[len(bom) :]
    crlf = "\r\n" in body and re.search(r"(?<!\r)\n", body) is None
    if crlf:
        body = body.replace("\r\n", "\n")
    if "\r" in body or "\r" in access_text:
        raise LayoutError("a lone carriage return was found; fix the line endings first")
    old = _parse(body, "the legacy file")
    if "include" in old:
        raise LayoutError("the legacy file has an `include`: it is not a single-file config")
    new_access = _parse(access_text, "the exported access tables")
    foreign = set(new_access) - {"access"}
    new_tables = new_access.get("access", {})
    if foreign or not isinstance(new_tables, dict) or set(new_tables) - set(ACCESS_TABLES):
        raise LayoutError("the exported text may hold only the eight [access.*] tables")
    blocks = _scan(body)
    _check_access_shapes(blocks)
    cut, _, first = _cut_access(body, blocks)
    insert = access_text if access_text.endswith("\n") or not access_text else access_text + "\n"
    if first is None:
        sep = "" if not cut or cut.endswith("\n\n") else ("\n" if cut.endswith("\n") else "\n\n")
        merged = cut + sep + insert
    else:
        head, tail = cut[:first], cut[first:]
        gap = "\n" if tail and not tail.startswith("\n") else ""
        merged = head + insert + gap + tail
    expected = dict(old)
    acc = {k: v for k, v in dict(old.get("access", {})).items() if k not in ACCESS_TABLES}
    acc.update(new_tables)
    if acc:
        expected["access"] = acc
    else:
        expected.pop("access", None)
    actual = _parse(merged, "the merged file")
    if actual != expected:
        raise LayoutError(
            "internal error: the merged file differs from the intended result (refusing to "
            "produce it)"
        )
    return bom + (merged.replace("\n", "\r\n") if crlf else merged)
