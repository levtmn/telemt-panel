"""The shadow-mode patch of a legacy ``/etc/telemt.toml`` (design 12.2, step 3). Pure: no I/O.

What changes
------------
``[server.api]``
    ``enabled = true``; ``listen = "0.0.0.0:<api_port>"``; ``whitelist`` is the UNION of what the
    file had and ``["127.0.0.1/32", "<hub>/32"]`` (an existing entry is never removed, an entry
    that already covers ours is not repeated); ``auth_header = ""`` (the old panel sends no
    header); ``read_only`` is left exactly as it was. ``[server.admin_api]``, the legacy alias, is
    patched in place when the file uses it.
``[general.links]``
    ``show = []``: telemt prints links (with secrets) into the journal on every reload.
mirrors (only when ``mirror_source_ips`` is not empty)
    a ``[[server.listeners]]`` entry on ``mirror_listen_port`` with ``proxy_protocol = true`` and
    ``[server] proxy_protocol_trusted_cidrs`` as the union of the existing list and the mirror
    source IPs (``/32``, ``/128``). If the file has no ``[[server.listeners]]`` at all, telemt
    listens on its built-in address; adding only the mirror listener would REPLACE it, so an
    explicit direct listener on ``0.0.0.0:<server.port>`` is added next to it (as design 10.3
    renders it) and a warning says that IPv6 is not covered.

How it changes it
-----------------
The edit is done on the text, at exact positions found by a small TOML scanner
(:class:`_Scanner`), so every other byte of the file stays as it was: comments, ordering, blank
lines, quoting, line endings (a CRLF file gets CRLF in the inserted lines), a UTF-8 BOM, the
``[access*]`` tables. ``tomlkit`` is used to refuse files that it (and the legacy panel, which
edits the same file with it) cannot read, and ``tomllib`` is the independent judge: after the
edit the result is re-parsed and compared with the old data plus exactly the intended changes,
and every old line that was not deliberately edited must still be there, in order. A scanner bug
therefore ends in a refusal, never in a corrupt file. Layouts the scanner does not edit (a
managed table written as an inline table or with dotted keys, ``include``) are refused with a
message that says what to fix by hand.

The patch is idempotent: patching a patched file returns the identical text and no ``changes``.

Secrets: the file holds user secrets, and may hold ``server.api.auth_header``. No message of this
module quotes a value of the file except the few managed, non-secret keys (``listen``,
``whitelist``, ``show``).
"""

from __future__ import annotations

import bisect
import copy
import hashlib
import ipaddress
import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal

import tomlkit
from tomlkit.exceptions import TOMLKitError

__all__ = [
    "MAX_CONFIG_BYTES",
    "PatchResult",
    "ShadowPatchError",
    "normalize_mirror_ips",
    "patch_telemt_toml",
]

#: telemt refuses to mutate a config larger than this (docs/design/research/telemt-api.md).
MAX_CONFIG_BYTES: Final = 8 * 1024 * 1024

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
_SAFE_VALUE_RE: Final = re.compile(r"[0-9A-Za-z.:/\[\]_-]*")
_BARE_KEY_CHARS: Final = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)
_SPACE: Final = " \t"
_ADDED_BANNER: Final = "# mtpanel shadow mode: added by `mtpanel shadow script`"


class ShadowPatchError(ValueError):
    """The file cannot be patched safely. The message never contains a value of the file."""


@dataclass(frozen=True, slots=True)
class PatchResult:
    """The outcome of :func:`patch_telemt_toml`.

    ``changes`` is empty exactly when ``new_text == old text`` (the file is already patched).
    The two digests are SHA-256 of the UTF-8 bytes of the old and the new text.
    """

    new_text: str
    changes: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    old_sha256: str = ""
    new_sha256: str = ""

    @property
    def is_noop(self) -> bool:
        return not self.changes


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# The scanner: positions of tables, keys and values in a VALID TOML text
# ---------------------------------------------------------------------------


class _ScanError(Exception):
    """The scanner met something it does not understand (the text is valid TOML)."""


@dataclass(frozen=True, slots=True)
class _ArrayInfo:
    open_pos: int
    close_pos: int
    last_elem_end: int | None
    comma_end: int | None  # just after a comma that follows the last element


@dataclass(frozen=True, slots=True)
class _KeyVal:
    path: tuple[str, ...]  # decoded key, relative to the table
    value_start: int
    value_end: int
    line_end: int  # just after the newline that ends the statement (or len(text))
    array: _ArrayInfo | None


@dataclass(slots=True)
class _Block:
    kind: Literal["root", "table", "aot"]
    path: tuple[str, ...]
    start: int  # offset of the header line (0 for the root block)
    header_end: int  # just after the header line (0 for the root block)
    kvs: list[_KeyVal] = field(default_factory=list)

    @property
    def insert_pos(self) -> int:
        """Where new lines of this table go: after its last key (or its header)."""
        return self.kvs[-1].line_end if self.kvs else self.header_end

    def find(self, key: str) -> _KeyVal | None:
        for kv in self.kvs:
            if kv.path == (key,):
                return kv
        return None


class _Scanner:
    """A forgiving single-pass scanner. It relies on the text having been parsed by tomllib."""

    def __init__(self, text: str) -> None:
        self.t = text
        self.n = len(text)

    # -- helpers ---------------------------------------------------------

    def _eol(self, i: int) -> int:
        j = self.t.find("\n", i)
        return self.n if j < 0 else j + 1

    def _skip_blank(self, i: int) -> int:
        t, n = self.t, self.n
        while i < n and t[i] in _SPACE:
            i += 1
        return i

    def _skip_ws_comments(self, i: int) -> int:
        t, n = self.t, self.n
        while i < n:
            c = t[i]
            if c in " \t\r\n":
                i += 1
            elif c == "#":
                j = t.find("\n", i)
                i = n if j < 0 else j
            else:
                break
        return i

    def _end_of_statement(self, i: int) -> int:
        """After a header or a value: optional blanks and comment, then the newline."""
        i = self._skip_blank(i)
        if i < self.n and self.t[i] == "#":
            return self._eol(i)
        if i < self.n and self.t[i] == "\r":
            i += 1
        if i < self.n and self.t[i] == "\n":
            return i + 1
        if i >= self.n:
            return self.n
        raise _ScanError("garbage after a statement")

    def _quoted(self, i: int) -> int:
        """End of the string that starts at ``i`` (single- or multi-line, basic or literal)."""
        t, n = self.t, self.n
        q = t[i]
        if t.startswith(q * 3, i):
            k = i + 3
            while k < n:
                if q == '"' and t[k] == "\\":
                    k += 2
                    continue
                if t.startswith(q * 3, k):
                    k += 3
                    extra = 0
                    while k < n and t[k] == q and extra < 2:
                        k += 1
                        extra += 1
                    return k
                k += 1
            raise _ScanError("unterminated multi-line string")
        k = i + 1
        while k < n:
            c = t[k]
            if q == '"' and c == "\\":
                k += 2
            elif c == q:
                return k + 1
            elif c == "\n":
                break
            else:
                k += 1
        raise _ScanError("unterminated string")

    def _key(self, i: int, stop: str) -> tuple[int, str]:
        """Scan a (dotted) key from ``i`` up to the ``stop`` character; return (index, raw)."""
        t, n = self.t, self.n
        start = i
        while True:
            i = self._skip_blank(i)
            if i >= n:
                raise _ScanError("unterminated key")
            c = t[i]
            if c in "\"'":
                i = self._quoted(i)
            else:
                j = i
                while j < n and t[j] in _BARE_KEY_CHARS:
                    j += 1
                if j == i:
                    raise _ScanError("bad key")
                i = j
            i = self._skip_blank(i)
            if i < n and t[i] == ".":
                i += 1
                continue
            if i < n and t[i] == stop:
                return i, t[start:i]
            raise _ScanError("bad key separator")

    @staticmethod
    def _decode_key(raw: str) -> tuple[str, ...]:
        try:
            tree: Any = tomllib.loads(f"{raw.strip()} = 0\n")
        except tomllib.TOMLDecodeError as exc:  # pragma: no cover - the text was validated
            raise _ScanError("undecodable key") from exc
        path: list[str] = []
        while isinstance(tree, dict):
            (key, tree), *rest = tree.items()
            if rest:  # pragma: no cover - a single key cannot make two
                raise _ScanError("bad key")
            path.append(key)
        return tuple(path)

    # -- values ----------------------------------------------------------

    def _value(self, i: int, in_container: bool) -> tuple[int, _ArrayInfo | None]:
        t, n = self.t, self.n
        if i >= n:
            raise _ScanError("missing value")
        c = t[i]
        if c in "\"'":
            return self._quoted(i), None
        if c == "[":
            return self._array(i)
        if c == "{":
            return self._inline_table(i), None
        stops = "#\r\n,]}" if in_container else "#\r\n"
        j = i
        while j < n and t[j] not in stops:
            j += 1
        while j > i and t[j - 1] in _SPACE:
            j -= 1
        if j == i:
            raise _ScanError("empty value")
        return j, None

    def _array(self, i: int) -> tuple[int, _ArrayInfo]:
        t = self.t
        open_pos = i
        i += 1
        last_elem_end: int | None = None
        comma_end: int | None = None
        while True:
            i = self._skip_ws_comments(i)
            if i >= self.n:
                raise _ScanError("unterminated array")
            if t[i] == "]":
                return i + 1, _ArrayInfo(open_pos, i, last_elem_end, comma_end)
            if t[i] == ",":
                raise _ScanError("stray comma")
            end, _ = self._value(i, True)
            last_elem_end, comma_end = end, None
            i = self._skip_ws_comments(end)
            if i < self.n and t[i] == ",":
                comma_end = i + 1
                i += 1

    def _inline_table(self, i: int) -> int:
        t = self.t
        i += 1
        while True:
            i = self._skip_ws_comments(i)
            if i >= self.n:
                raise _ScanError("unterminated inline table")
            if t[i] == "}":
                return i + 1
            i, _ = self._key(i, "=")
            i = self._skip_ws_comments(i + 1)
            i, _ = self._value(i, True)
            i = self._skip_ws_comments(i)
            if i < self.n and t[i] == ",":
                i += 1

    # -- statements ------------------------------------------------------

    def scan(self) -> list[_Block]:
        t, n = self.t, self.n
        blocks = [_Block("root", (), 0, 0)]
        i = 0
        while i < n:
            line_start = i
            i = self._skip_blank(i)
            if i >= n:
                break
            c = t[i]
            if c == "\n":
                i += 1
            elif c == "\r" and t.startswith("\r\n", i):
                i += 2
            elif c == "#":
                i = self._eol(i)
            elif c == "[":
                is_aot = t.startswith("[[", i)
                close = "]]" if is_aot else "]"
                j, raw = self._key(i + (2 if is_aot else 1), "]")
                if not t.startswith(close, j):
                    raise _ScanError("bad table header")
                header_end = self._end_of_statement(j + len(close))
                blocks.append(
                    _Block(
                        "aot" if is_aot else "table", self._decode_key(raw), line_start, header_end
                    )
                )
                i = header_end
            else:
                j, raw = self._key(i, "=")
                value_start = self._skip_blank(j + 1)
                value_end, array = self._value(value_start, False)
                line_end = self._end_of_statement(value_end)
                blocks[-1].kvs.append(
                    _KeyVal(self._decode_key(raw), value_start, value_end, line_end, array)
                )
                i = line_end
        return blocks


# ---------------------------------------------------------------------------
# Edits
# ---------------------------------------------------------------------------

_Net = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class _Edit:
    start: int
    end: int
    text: str
    order: int
    whole_lines: bool  # complete new lines inserted at a line boundary: touches no old line


def _apply(text: str, edits: Sequence[_Edit]) -> str:
    """Apply non-overlapping edits; edits at the same position keep their ``order``."""
    out = text
    for e in sorted(edits, key=lambda e: (e.start, e.order), reverse=True):
        out = out[: e.start] + e.text + out[e.end :]
    return out


def _quote(value: str) -> str:
    """A TOML basic string for a value that the caller already validated (IPs, CIDRs)."""
    if not _SAFE_VALUE_RE.fullmatch(value):  # pragma: no cover - callers validate first
        raise ShadowPatchError("internal error: unexpected character in a generated value")
    return f'"{value}"'


def _array_text(items: Sequence[str]) -> str:
    return "[" + ", ".join(_quote(i) for i in items) + "]"


def _list(items: Sequence[str]) -> str:
    return ", ".join(f'"{i}"' for i in items)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def _hub_cidr(hub_awg_ip: str) -> ipaddress.IPv4Network:
    try:
        ip = ipaddress.IPv4Address(hub_awg_ip.strip())
    except (ValueError, AttributeError) as exc:
        raise ShadowPatchError("hub_awg_ip is not an IPv4 address") from exc
    # 127.0.0.1 exactly: the loopback node (the control host's own telemt) sees the panel there
    if ip.is_unspecified or ip.is_multicast or (ip.is_loopback and str(ip) != "127.0.0.1"):
        raise ShadowPatchError("hub_awg_ip must be a routable unicast address or 127.0.0.1")
    return ipaddress.IPv4Network(f"{ip}/32")


def _mirror_cidrs(ips: Sequence[str]) -> list[str]:
    seen: dict[str, None] = {}
    for raw in ips:
        try:
            ip = ipaddress.ip_address(raw.strip())
        except (ValueError, AttributeError) as exc:
            raise ShadowPatchError("a mirror source IP is not an IP address") from exc
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
            raise ShadowPatchError("a mirror source IP must be a routable unicast address")
        seen[f"{ip}/{ip.max_prefixlen}"] = None
    return list(seen)


def normalize_mirror_ips(ips: Sequence[str]) -> list[str]:
    """Mirror source IPs as unique ``/32`` / ``/128`` CIDRs (IPv4-mapped IPv6 becomes IPv4)."""
    return _mirror_cidrs(ips)


def _check_port(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ShadowPatchError(f"{name} must be a TCP port (1..65535)")
    return value


def _network(entry: str, where: str) -> _Net:
    try:
        return ipaddress.ip_network(entry.strip(), strict=False)
    except ValueError as exc:
        raise ShadowPatchError(f"{where} holds an entry that is not an IP network") from exc


def _covers(wide: _Net, narrow: _Net) -> bool:
    """True when every address of ``narrow`` is in ``wide``."""
    if isinstance(wide, ipaddress.IPv4Network) and isinstance(narrow, ipaddress.IPv4Network):
        return narrow.subnet_of(wide)
    if isinstance(wide, ipaddress.IPv6Network) and isinstance(narrow, ipaddress.IPv6Network):
        return narrow.subnet_of(wide)
    return False


def _as_table(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ShadowPatchError(f"[{name}] must be a table")
    return value


def _str_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ShadowPatchError(f"{name} must be an array of strings")
    return list(value)


def _parse_listen(value: Any) -> int:
    """The port of ``listen = "host:port"`` (``[v6]:port`` too)."""
    if not isinstance(value, str):
        raise ShadowPatchError("server.api.listen must be a string")
    host, sep, port = value.strip().rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ShadowPatchError('server.api.listen must look like "host:port"')
    return int(port)


# ---------------------------------------------------------------------------
# The planner
# ---------------------------------------------------------------------------


class _Plan:
    """Collects the text edits and, separately, the data-level intent of one patch run."""

    def __init__(self, body: str, blocks: list[_Block]) -> None:
        self.body = body
        self.blocks = blocks
        crlf = "\r\n" in body and re.search(r"(?<!\r)\n", body) is None
        self.eol = "\r\n" if crlf else "\n"
        self.edits: list[_Edit] = []
        self.appended: list[str] = []  # blocks appended at the end of the file
        self.changes: list[str] = []
        self.warnings: list[str] = []
        # what the data must look like afterwards, independent of the text edits
        self.ops: list[tuple[str, tuple[str, ...], Any]] = []
        self.final_edits: list[_Edit] = []
        self._order = 0

    def _next(self) -> int:
        self._order += 1
        return self._order

    # -- primitive text edits ------------------------------------------------

    def replace(self, start: int, end: int, text: str) -> None:
        self.edits.append(_Edit(start, end, text, self._next(), whole_lines=False))

    def insert_lines(self, pos: int, lines: list[str]) -> None:
        """Insert complete lines at a line boundary ``pos`` (after a statement)."""
        text = "".join(line + self.eol for line in lines)
        self.edits.append(_Edit(pos, pos, text, self._next(), whole_lines=True))

    def array_append(self, kv: _KeyVal, items: list[str]) -> None:
        """Add ``items`` to the array value of ``kv`` without touching the rest of it."""
        info = kv.array
        if info is None:  # pragma: no cover - callers check the type first
            raise ShadowPatchError("internal error: not an array")
        joined = ", ".join(_quote(i) for i in items)
        if info.last_elem_end is None:
            self.replace(info.open_pos + 1, info.open_pos + 1, joined)
        elif info.comma_end is None:
            self.replace(info.last_elem_end, info.last_elem_end, ", " + joined)
        else:
            self.replace(info.comma_end, info.comma_end, " " + joined + ",")

    def append_block(self, header: str, lines: list[str]) -> None:
        self.appended.append(self.eol.join([header, *lines]) + self.eol)

    # -- data-level intent ----------------------------------------------------

    def expect_set(self, path: tuple[str, ...], value: Any) -> None:
        self.ops.append(("set", path, value))

    def expect_extend(self, path: tuple[str, ...], items: list[Any]) -> None:
        self.ops.append(("extend", path, items))

    def expect_append(self, path: tuple[str, ...], item: dict[str, Any]) -> None:
        self.ops.append(("append", path, item))

    def expected(self, old: dict[str, Any]) -> dict[str, Any]:
        data = copy.deepcopy(old)
        for op, path, value in self.ops:
            node = data
            for key in path[:-1]:
                node = node.setdefault(key, {})
            if op == "set":
                node[path[-1]] = copy.deepcopy(value)
            elif op == "extend":
                node.setdefault(path[-1], []).extend(copy.deepcopy(value))
            else:
                node.setdefault(path[-1], []).append(copy.deepcopy(value))
        return data

    # -- lookups ----------------------------------------------------------------

    def table(self, path: tuple[str, ...]) -> _Block | None:
        found = [b for b in self.blocks if b.kind == "table" and b.path == path]
        return found[0] if found else None

    def require_plain(self, path: tuple[str, ...], label: str, form: str = "table") -> None:
        """Refuse when ``path`` is written as an inline table, a static array or dotted keys."""
        for block in self.blocks:
            if block.path[: len(path)] == path:
                continue  # the table itself, or one of its sub-tables
            for kv in block.kvs:
                full = block.path + kv.path
                if full == path[: len(full)] or full[: len(path)] == path:
                    brackets = f"[[{'.'.join(path)}]]" if form == "aot" else f"[{'.'.join(path)}]"
                    raise ShadowPatchError(
                        f"{label} is written as an inline table, a static array or with dotted "
                        f"keys; rewrite it as regular {brackets} table(s) first"
                    )

    # -- finishing ---------------------------------------------------------------

    def render(self) -> str:
        """The new text: all edits, plus the blocks appended at the end of the file."""
        edits = list(self.edits)
        n = len(self.body)
        needs_final_eol = n > 0 and not self.body.endswith("\n")
        if self.appended:
            blank = "" if self.body.endswith(("\n\n", "\n\r\n")) else self.eol
            text = blank + _ADDED_BANNER + self.eol + self.eol.join(self.appended)
            edits.append(_Edit(n, n, text, self._next(), whole_lines=True))
        if needs_final_eol and any(e.start == n for e in edits):
            edits.append(_Edit(n, n, self.eol, 0, whole_lines=False))
        self.final_edits = edits
        return _apply(self.body, edits)

    def touched_lines(self, line_starts: list[int]) -> set[int]:
        """Indexes of the old lines that an edit changed (inserted whole lines touch none)."""
        top = max(len(self.body) - 1, 0)

        def line_of(off: int) -> int:
            return bisect.bisect_right(line_starts, min(off, top)) - 1

        touched: set[int] = set()
        for e in self.final_edits:
            if not e.whole_lines:
                touched.update(range(line_of(e.start), line_of(max(e.start, e.end - 1)) + 1))
        return touched


def patch_telemt_toml(
    text: str,
    *,
    hub_awg_ip: str,
    mirror_source_ips: Sequence[str],
    mirror_listen_port: int,
    api_port: int = 9091,
) -> PatchResult:
    """Patch ``text`` (a legacy ``telemt.toml``) for shadow mode; see the module docstring.

    Raises :class:`ShadowPatchError` (a ``ValueError``) when the text is not a telemt config that
    can be patched safely: invalid TOML, not a telemt file, an ``include``, a non-empty
    ``server.api.auth_header`` (shadow mode needs it empty; the value is NOT shown), an API
    listening on another port than ``api_port``, a listener on the mirror port that does not use
    PROXY protocol, or a layout the editor does not handle.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    hub = _hub_cidr(hub_awg_ip)
    mirrors = _mirror_cidrs(mirror_source_ips)
    api_port = _check_port(api_port, "api_port")
    mirror_port = _check_port(mirror_listen_port, "mirror_listen_port")
    if mirrors and mirror_port == api_port:
        raise ShadowPatchError("the mirror listener port must differ from the API port")
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise ShadowPatchError("the file is larger than 8 MiB (telemt refuses such files)")

    old_sha = _sha256(text)
    bom = _BOM if text.startswith(_BOM) else ""
    body = text[len(bom) :]
    data = _parse_telemt(body)
    plan = _Plan(body, _scan(body))
    if bom:
        plan.warnings.append("the file starts with a UTF-8 BOM: kept as it is")

    server = _as_table(data.get("server", {}), "server")
    api_key = _api_key(server)
    api = _as_table(server.get(api_key, {}), f"server.{api_key}")
    _plan_api(plan, api, api_key, hub, api_port)
    general = _as_table(data.get("general", {}), "general")
    _plan_links(plan, _as_table(general.get("links", {}), "general.links"))
    if mirrors:
        _plan_mirrors(plan, server, mirrors, mirror_port)
    else:
        plan.warnings.append(
            "no mirror entry points are registered for this node: no PROXY listener was added"
        )

    new_body = plan.render()
    _verify(plan, data, body, new_body)
    new_text = bom + new_body
    return PatchResult(
        new_text=new_text,
        changes=plan.changes,
        warnings=plan.warnings,
        old_sha256=old_sha,
        new_sha256=_sha256(new_text),
    )


# ---------------------------------------------------------------------------
# Parsing and checks
# ---------------------------------------------------------------------------


def _parse_telemt(body: str) -> dict[str, Any]:
    try:
        data = tomllib.loads(body)
    except tomllib.TOMLDecodeError as exc:
        raise ShadowPatchError(f"the file is not valid TOML: {exc}") from None
    try:
        tomlkit.parse(body)
    except TOMLKitError as exc:
        raise ShadowPatchError(
            "the file is valid TOML but the tomlkit parser (used by the old panel) rejects it: "
            + type(exc).__name__
        ) from None
    if "include" in data:
        raise ShadowPatchError(
            "the file has an `include` line: this is a managed layout, not a legacy node; "
            "shadow mode patches a single-file /etc/telemt.toml"
        )
    if not _TELEMT_SECTIONS & data.keys():
        raise ShadowPatchError(
            "the file does not look like a telemt config (none of "
            + ", ".join(f"[{s}]" for s in sorted(_TELEMT_SECTIONS))
            + " is present)"
        )
    if "access" in data:
        _as_table(data["access"], "access")
    return data


def _scan(body: str) -> list[_Block]:
    try:
        return _Scanner(body).scan()
    except _ScanError as exc:
        raise ShadowPatchError(f"cannot analyse the layout of the file ({exc})") from None


def _api_key(server: dict[str, Any]) -> str:
    if "api" in server and "admin_api" in server:
        raise ShadowPatchError(
            "both [server.api] and its legacy alias [server.admin_api] are present; "
            "remove one of them by hand"
        )
    return "admin_api" if "admin_api" in server else "api"


# ---------------------------------------------------------------------------
# [server.api]
# ---------------------------------------------------------------------------


def _plan_api(
    plan: _Plan, api: dict[str, Any], api_key: str, hub: ipaddress.IPv4Network, api_port: int
) -> None:
    path = ("server", api_key)
    label = f"[server.{api_key}]"
    plan.require_plain(path, label)
    block = plan.table(path)
    desired_listen = f"0.0.0.0:{api_port}"
    ours: list[ipaddress.IPv4Network] = list(
        dict.fromkeys([ipaddress.IPv4Network("127.0.0.1/32"), hub])  # hub == 127.0.0.1: local node
    )
    ours_text = [str(n) for n in ours]

    # -- checks that do not depend on the layout ------------------------------
    enabled = api.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ShadowPatchError(f"{label}.enabled must be a boolean")
    auth = api.get("auth_header", "")
    if not isinstance(auth, str):
        raise ShadowPatchError(f"{label}.auth_header must be a string")
    if auth != "":
        raise ShadowPatchError(
            f"{label}.auth_header is already set (the value is not shown): shadow mode needs it "
            "empty because the old panel sends no Authorization header. Clear it by hand and "
            "update the old panel first, or do not run shadow mode on this node"
        )
    if "listen" in api and _parse_listen(api["listen"]) != api_port:
        raise ShadowPatchError(
            f"{label}.listen uses another port than the node's API port {api_port}; the old "
            "panel calls that port, so changing it would break it. Register the node with the "
            "port from the file, or change both by hand"
        )
    existing_wl = _str_list(api["whitelist"], f"{label}.whitelist") if "whitelist" in api else []
    nets = [_network(e, f"{label}.whitelist") for e in existing_wl]
    read_only = api.get("read_only", False)
    if not isinstance(read_only, bool):
        raise ShadowPatchError(f"{label}.read_only must be a boolean")
    missing = [str(n) for n in ours if not any(_covers(w, n) for w in nets)]

    if read_only:
        plan.warnings.append(
            f"{label}.read_only is true: the new panel can observe but not change users "
            "(fine for shadow mode; the cutover needs read_only = false)"
        )
    if "enabled" in api and not enabled:
        plan.warnings.append(f"{label}.enabled was false: the API is turned on")
    if "whitelist" in api and not existing_wl:
        plan.warnings.append(
            f"{label}.whitelist was empty (telemt then allows every source): it is replaced by "
            "the explicit list"
        )
    if any(n.prefixlen == 0 for n in nets):
        plan.warnings.append(f"{label}.whitelist contains a catch-all network: kept as it is")
    kept = [e for e, n in zip(existing_wl, nets, strict=True) if n not in ours]
    if kept:
        plan.warnings.append(
            f"{label}.whitelist keeps {len(kept)} existing "
            f"{'entry' if len(kept) == 1 else 'entries'} (an existing entry is never removed)"
        )

    # -- the intent, then the edits ---------------------------------------------
    plan.expect_set((*path, "enabled"), True)
    plan.expect_set((*path, "listen"), desired_listen)
    plan.expect_set((*path, "auth_header"), "")
    if "whitelist" in api:
        plan.expect_extend((*path, "whitelist"), missing)
    else:
        plan.expect_set((*path, "whitelist"), ours_text)

    if block is None:
        plan.append_block(
            f"[server.{api_key}]",
            [
                "enabled = true",
                f"listen = {_quote(desired_listen)}",
                f"whitelist = {_array_text(ours_text)}",
                'auth_header = ""',
            ],
        )
        plan.changes.append(
            f"[server.{api_key}]: table added (enabled, listen, whitelist, auth_header)"
        )
        return
    new_lines: list[str] = []
    en_kv = block.find("enabled")
    if en_kv is None:
        new_lines.append("enabled = true")
        plan.changes.append(f"server.{api_key}.enabled: added (true)")
    elif not enabled:
        plan.replace(en_kv.value_start, en_kv.value_end, "true")
        plan.changes.append(f"server.{api_key}.enabled: false -> true")
    li_kv = block.find("listen")
    if li_kv is None:
        new_lines.append(f"listen = {_quote(desired_listen)}")
        plan.changes.append(f'server.{api_key}.listen: added ("{desired_listen}")')
    elif api["listen"] != desired_listen:
        plan.replace(li_kv.value_start, li_kv.value_end, _quote(desired_listen))
        plan.changes.append(f'server.{api_key}.listen: "{api["listen"]}" -> "{desired_listen}"')
    wl_kv = block.find("whitelist")
    if wl_kv is None:
        new_lines.append(f"whitelist = {_array_text(ours_text)}")
        plan.changes.append(f"server.{api_key}.whitelist: added [{_list(ours_text)}]")
    elif missing:
        plan.array_append(wl_kv, missing)
        plan.changes.append(f"server.{api_key}.whitelist: added {_list(missing)}")
    if block.find("auth_header") is None:
        new_lines.append('auth_header = ""')
        plan.changes.append(f"server.{api_key}.auth_header: added (empty)")
    if new_lines:
        plan.insert_lines(block.insert_pos, new_lines)


# ---------------------------------------------------------------------------
# [general.links]
# ---------------------------------------------------------------------------


def _plan_links(plan: _Plan, links: dict[str, Any]) -> None:
    path = ("general", "links")
    plan.require_plain(path, "[general.links]")
    plan.expect_set((*path, "show"), [])
    if "show" in links and links["show"] == []:
        return
    block = plan.table(path)
    if block is None:
        plan.append_block("[general.links]", ["show = []"])
        plan.changes.append("general.links.show: added ([])")
        return
    kv = block.find("show")
    if kv is None:
        plan.insert_lines(block.insert_pos, ["show = []"])
        plan.changes.append("general.links.show: added ([])")
        return
    plan.replace(kv.value_start, kv.value_end, "[]")
    plan.changes.append(f"general.links.show: {_describe_show(links['show'])} -> []")


def _describe_show(value: Any) -> str:
    """``show`` is ``"*"`` or a list of user names; neither is a secret, but stay terse."""
    if isinstance(value, list):
        return f"a list of {len(value)}"
    if value == "*":
        return '"*"'
    return type(value).__name__


# ---------------------------------------------------------------------------
# Mirrors: listener and trusted CIDRs
# ---------------------------------------------------------------------------


def _effective_port(listener: dict[str, Any], default: int) -> int:
    port = listener.get("port", default)
    if isinstance(port, bool) or not isinstance(port, int):
        raise ShadowPatchError("a [[server.listeners]] port must be an integer")
    return port


def _listen_addr(server: dict[str, Any], key: str, default: str) -> str:
    value = server.get(key, default)
    if not isinstance(value, str):
        raise ShadowPatchError(f"server.{key} must be a string")
    if value:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ShadowPatchError(f"server.{key} is not an IP address") from exc
    return value


def _plan_mirrors(
    plan: _Plan, server: dict[str, Any], mirrors: list[str], mirror_port: int
) -> None:
    plan.require_plain(("server",), "[server]")
    plan.require_plain(("server", "listeners"), "server.listeners", form="aot")
    default_pp = server.get("proxy_protocol", False)
    if not isinstance(default_pp, bool):
        raise ShadowPatchError("server.proxy_protocol must be a boolean")
    server_port = server.get("port", 443)
    if isinstance(server_port, bool) or not isinstance(server_port, int):
        raise ShadowPatchError("server.port must be an integer")
    if default_pp:
        plan.warnings.append(
            "server.proxy_protocol is true: every listener without its own setting expects "
            "PROXY headers"
        )

    # -- trusted CIDRs ----------------------------------------------------------
    key = "proxy_protocol_trusted_cidrs"
    existing: list[str] = []
    if key in server:
        existing = _str_list(server[key], f"server.{key}")
    nets = [_network(e, f"server.{key}") for e in existing]
    if any(n.prefixlen == 0 for n in nets):
        plan.warnings.append(
            f"server.{key} contains a catch-all network: any host may forge PROXY headers "
            "(and client IPs); kept as it is"
        )
    wanted = [m for m in mirrors if not any(_covers(w, _network(m, "")) for w in nets)]
    if key in server:
        plan.expect_extend(("server", key), wanted)
    else:
        plan.expect_set(("server", key), wanted)
    if wanted:
        server_block = plan.table(("server",))
        kv = server_block.find(key) if server_block is not None else None
        if server_block is None:
            plan.append_block("[server]", [f"{key} = {_array_text(wanted)}"])
        elif kv is None:
            plan.insert_lines(server_block.insert_pos, [f"{key} = {_array_text(wanted)}"])
        else:
            plan.array_append(kv, wanted)
        plan.changes.append(f"server.{key}: added {_list(wanted)}")

    # -- listeners --------------------------------------------------------------
    raw = server.get("listeners")
    if raw is not None and not (isinstance(raw, list) and all(isinstance(x, dict) for x in raw)):
        raise ShadowPatchError("server.listeners must be an array of tables ([[server.listeners]])")
    listeners: list[dict[str, Any]] = raw or []
    mirror_table = {"ip": "0.0.0.0", "port": mirror_port, "proxy_protocol": True}  # noqa: S104
    mirror_lines = ['ip = "0.0.0.0"', f"port = {mirror_port}", "proxy_protocol = true"]
    mirror_change = (
        f"server.listeners: added the mirror listener 0.0.0.0:{mirror_port} (proxy_protocol = true)"
    )
    if not listeners:
        if mirror_port == server_port:
            raise ShadowPatchError(
                "the mirror listener port equals server.port: the direct listener would "
                "collide with it; choose another mirror port"
            )
        direct_ips = [_listen_addr(server, "listen_addr_ipv4", "0.0.0.0")]  # noqa: S104
        v6 = _listen_addr(server, "listen_addr_ipv6", "")
        if v6:
            direct_ips.append(v6)
        for ip in direct_ips:
            plan.append_block(
                "[[server.listeners]]",
                [f"ip = {_quote(ip)}", f"port = {server_port}", "proxy_protocol = false"],
            )
            plan.expect_append(
                ("server", "listeners"), {"ip": ip, "port": server_port, "proxy_protocol": False}
            )
            plan.changes.append(
                f"server.listeners: added the direct listener {ip}:{server_port} "
                "(proxy_protocol = false)"
            )
        plan.append_block("[[server.listeners]]", mirror_lines)
        plan.expect_append(("server", "listeners"), mirror_table)
        plan.changes.append(mirror_change)
        plan.warnings.append(
            "the file had no [[server.listeners]]: telemt listened on its built-in address, "
            f"which an explicit listener on 0.0.0.0:{server_port} now keeps; IPv6 is not "
            'listened on unless you add a [[server.listeners]] entry with ip = "::"; check '
            f"`ss -ltn` for :{server_port} after the restart"
        )
        return
    on_port = [li for li in listeners if _effective_port(li, server_port) == mirror_port]
    for li in on_port:
        if li.get("proxy_protocol", default_pp) is not True:
            raise ShadowPatchError(
                f"a [[server.listeners]] entry on port {mirror_port} exists without "
                "proxy_protocol = true; a direct listener cannot share the mirror port"
            )
    if on_port:
        return
    last = [b for b in plan.blocks if b.path[:2] == ("server", "listeners")][-1]
    plan.insert_lines(last.insert_pos, ["", "[[server.listeners]]", *mirror_lines])
    plan.expect_append(("server", "listeners"), mirror_table)
    plan.changes.append(mirror_change)


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def _lines(text: str) -> list[str]:
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def _verify(plan: _Plan, old_data: dict[str, Any], old_body: str, new_body: str) -> None:
    """Judge the result independently of the editor; any failure refuses the whole patch."""

    def fail(why: str) -> ShadowPatchError:
        return ShadowPatchError(
            f"internal check failed ({why}); this is a bug in mtpanel and the file was not "
            "changed: do not run shadow mode on this node, report it"
        )

    if not plan.changes:
        if new_body != old_body:
            raise fail("edits without changes")
        return
    if new_body == old_body:
        raise fail("changes without edits")
    try:
        new_data = tomllib.loads(new_body)
        tomlkit.parse(new_body)
    except (tomllib.TOMLDecodeError, TOMLKitError):
        raise fail("the result is not valid TOML") from None
    if new_data != plan.expected(old_data):
        raise fail("the data differs from the intended one")
    old_lines, new_lines = _lines(old_body), _lines(new_body)
    starts = [0]
    for line in old_lines:
        starts.append(starts[-1] + len(line))
    touched = plan.touched_lines(starts)
    pos = 0
    for idx, line in enumerate(old_lines):
        if idx in touched:
            continue
        while pos < len(new_lines) and new_lines[pos] != line:
            pos += 1
        if pos == len(new_lines):
            raise fail("an untouched line is missing or out of order")
        pos += 1
