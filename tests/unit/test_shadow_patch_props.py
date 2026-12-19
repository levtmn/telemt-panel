"""Property tests of the shadow patch: random telemt-like files must be patched exactly.

The generator writes a telemt config with the managed constructs spelled in many ways (absent,
single-line, multi-line with comments, quoted, aliased) between unrelated tables full of awkward
but valid TOML (inline tables, multi-line strings that look like headers, comments), in random
table order, with LF or CRLF line endings, an optional BOM and an optional final newline. Every
line the generator emits is tagged managed or not, so the test can demand that every UNMANAGED
line survives, in order.
"""

# ruff: noqa: S104

from __future__ import annotations

import ipaddress
import json
import tomllib
from dataclasses import dataclass
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mtpanel.shadow.patch import _Scanner  # the scanner is tested against tomllib below
from tests.unit.test_shadow_support import patch

PROP = settings(
    max_examples=250,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)

Line = tuple[str, bool]  # (text, managed)
HEX32 = st.text(alphabet="0123456789abcdef", min_size=32, max_size=32)
COMMENT = st.one_of(
    st.just(""),
    st.text(alphabet="abc [server.api] =#\"'", max_size=15).map(
        lambda s: "  # " + s.replace("\n", " ")
    ),
)
TOML_TEXT = st.text(alphabet="ab[]{}#=\"'\\ .,é-", max_size=14).map(json.dumps)
OURS = ("127.0.0.1/32", "10.66.0.1/32")
MIRRORS = ("203.0.113.7", "198.51.100.1", "2001:db8::7")


@dataclass(frozen=True)
class Doc:
    text: str
    eol: str
    bom: bool
    mirrors: tuple[str, ...]
    lines: list[Line]


def _kv(draw: st.DrawFn, key: str, value: str, managed: bool = False) -> Line:
    comment = draw(COMMENT)
    sep = draw(st.sampled_from([" = ", "=", "  =  "]))
    quote = draw(st.sampled_from([key, f'"{key}"']))
    return (f"{quote}{sep}{value}{comment}", managed)


def _array(draw: st.DrawFn, items: list[str], managed: bool) -> list[Line]:
    """A TOML array of strings, on one line or on several with comments and a trailing comma."""
    body = [json.dumps(i) for i in items]
    style = draw(st.sampled_from(["single", "multi", "multi-trailing"]))
    if style == "single" or not body:
        shape = draw(st.sampled_from(["[]", "[ ]"])) if not body else ""
        return [("[" + ", ".join(body) + "]" if body else shape, managed)]
    lines: list[Line] = [("[", managed)]
    for idx, item in enumerate(body):
        comma = "," if idx < len(body) - 1 or style == "multi-trailing" else ""
        note = draw(COMMENT)
        lines.append((f"  {item}{comma}{note}", managed))
        if draw(st.booleans()):
            lines.append(("  # interleaved comment [server.api]", managed))
    lines.append(("]", managed))
    return lines


def _assign(draw: st.DrawFn, key: str, value_lines: list[Line], managed: bool) -> list[Line]:
    """``key = <value>`` where the value may span lines; trailing comment on the first line."""
    first, tail = value_lines[0], value_lines[1:]
    comment = draw(COMMENT)
    sep = draw(st.sampled_from([" = ", "=", "  =  "]))
    quoted = draw(st.sampled_from([key, f'"{key}"']))
    out = [(f"{quoted}{sep}{first[0]}{comment}", managed)]
    out.extend(tail)
    return out


def _filler(draw: st.DrawFn, idx: int) -> list[Line]:
    """An unrelated table with awkward values."""
    lines: list[Line] = [(f"[extra{idx}.sub]" if draw(st.booleans()) else f"[extra{idx}]", False)]
    for k in range(draw(st.integers(0, 4))):
        kind = draw(st.integers(0, 7))
        name = f"k{k}"
        if kind == 0:
            lines.append((f"{name} = {draw(st.integers(-5, 99999))}{draw(COMMENT)}", False))
        elif kind == 1:
            lines.append((f"{name} = {draw(TOML_TEXT)}{draw(COMMENT)}", False))
        elif kind == 2:
            lines.append(
                (f"{name} = {{ a = {draw(TOML_TEXT)}, b = [1, 2, {{ c = true }}] }}", False)
            )
        elif kind == 3:
            lines += [
                (f'{name} = """', False),
                ("[server.api]", False),
                ('enabled = false"""', False),
            ]
        elif kind == 4:
            lines += [
                (f"{name} = '''", False),
                ("[general.links]", False),
                ("show = '*'", False),
                ("'''", False),
            ]
        elif kind == 5:
            lines.append((f'{name} = [[1, 2], [3, "]"]]', False))
        elif kind == 6:
            lines.append((f"{name} = 2026-06-30 20:59:00Z  # a datetime with a space", False))
        else:
            lines += [
                (f"{name} = [", False),
                ("  # [[server.listeners]]", False),
                ("  1,", False),
                ("]", False),
            ]
        if draw(st.booleans()):
            lines.append(("", False))
        if draw(st.booleans()):
            lines.append(("# [server.api] in a comment", False))
    return lines


def _api(draw: st.DrawFn, key: str) -> list[Line] | None:
    if not draw(st.booleans()):
        return None
    body: list[Line] = []
    header = f"[server.{key}]" if draw(st.booleans()) else f"[ server . {key} ]"
    en = draw(st.sampled_from([None, "true", "false"]))
    if en:
        body.append(_kv(draw, "enabled", en, True))
    listen = draw(
        st.sampled_from(
            [None, '"127.0.0.1:9091"', '"0.0.0.0:9091"', '"[::]:9091"', "'10.0.0.5:9091'"]
        )
    )
    if listen:
        body.append(_kv(draw, "listen", listen, True))
    wl = draw(
        st.sampled_from(
            [
                None,
                [],
                ["127.0.0.1/32"],
                ["10.66.0.1/32"],
                list(OURS),
                ["192.0.2.0/24"],
                ["127.0.0.0/8", "10.66.0.0/24"],
                ["0.0.0.0/0"],
            ]
        )
    )
    if wl is not None:
        body += _assign(draw, "whitelist", _array(draw, wl, True), True)
    if draw(st.booleans()):
        body.append(_kv(draw, "auth_header", '""'))
    ro = draw(st.sampled_from([None, "true", "false"]))
    if ro:
        body.append(_kv(draw, "read_only", ro))
    if draw(st.booleans()):
        body.append(_kv(draw, "minimal_runtime_enabled", "true"))
    return [(header, False), *body]


def _links(draw: st.DrawFn) -> list[Line] | None:
    shape = draw(st.sampled_from([None, "none", "star", "list", "empty", "public"]))
    if shape is None:
        return None
    lines: list[Line] = [("[general.links]", False)]
    if shape == "star":
        lines.append(_kv(draw, "show", '"*"', True))
    elif shape == "list":
        lines += _assign(draw, "show", _array(draw, ["alice", "bob"], True), True)
    elif shape == "empty":
        lines += _assign(draw, "show", _array(draw, [], True), True)
    elif shape == "public":
        lines.append(_kv(draw, "public_host", '"h.example.com"'))
    return lines


def _server(draw: st.DrawFn, mirrors: bool) -> tuple[list[Line], int] | None:
    if not draw(st.booleans()):
        return None
    port = draw(st.sampled_from([443, 8080, 9443]))
    lines: list[Line] = [("[server]", False)]
    lines.append(_kv(draw, "port", str(port), False))
    if mirrors:
        existing = draw(
            st.sampled_from(
                [
                    None,
                    [],
                    ["198.51.100.9/32"],
                    ["203.0.113.0/24"],
                    ["0.0.0.0/0"],
                    ["198.51.100.1"],
                    ["2001:db8::/32", "203.0.113.7/32"],
                ]
            )
        )
        if existing is not None:
            lines += _assign(
                draw, "proxy_protocol_trusted_cidrs", _array(draw, existing, True), True
            )
    return lines, port


def _listeners(draw: st.DrawFn, mirrors: bool, server_port: int) -> list[list[Line]]:
    blocks: list[list[Line]] = []
    if not draw(st.booleans()):
        return blocks
    for port in draw(st.lists(st.sampled_from([server_port, 8444]), min_size=1, max_size=2)):
        blocks.append(
            [("[[server.listeners]]", False), ('ip = "0.0.0.0"', False), (f"port = {port}", False)]
        )
    if mirrors and draw(st.booleans()):
        blocks.append(
            [
                ("[[server.listeners]]", False),
                ('ip = "0.0.0.0"', False),
                ("port = 8443", False),
                ("proxy_protocol = true", False),
            ]
        )
    return blocks


@st.composite
def docs(draw: st.DrawFn) -> Doc:
    mirrors = draw(st.lists(st.sampled_from(MIRRORS), max_size=3, unique=True))
    alias = draw(st.sampled_from(["api", "api", "api", "admin_api"]))
    chunks: list[list[Line]] = []
    server = _server(draw, bool(mirrors))
    server_port = 443
    if server is not None:
        chunks.append(server[0])
        server_port = server[1]
    for part in (_api(draw, alias), _links(draw)):
        if part is not None:
            chunks.append(part)
    chunks.extend(_listeners(draw, bool(mirrors), server_port))
    users = draw(
        st.lists(st.tuples(st.sampled_from("abcdef"), HEX32), max_size=6, unique_by=lambda t: t[0])
    )
    chunks.append(
        [
            ("# users", False),
            ("[access.users]", False),
            *[(f'{n} = "{s}"', False) for n, s in users],
        ]
    )
    chunks.append([("[censorship]", False), ('tls_domain = "a.example.com"', False)])
    chunks.append(
        [("[general]", False), ("use_middle_proxy = true", False), ("modes.tls = true", False)]
    )
    for i in range(draw(st.integers(0, 3))):
        chunks.append(_filler(draw, i))
    order = draw(st.permutations(range(len(chunks))))
    lines: list[Line] = []
    if draw(st.booleans()):
        lines += [("# leading comment", False), ("", False)]
    for idx in order:
        lines.extend(chunks[idx])
        if draw(st.booleans()):
            lines.append(("", False))
    eol = draw(st.sampled_from(["\n", "\r\n"]))
    text = eol.join(t for t, _ in lines)
    if draw(st.booleans()):
        text += eol
    bom = draw(st.booleans())
    if bom:
        text = "﻿" + text
    return Doc(text, eol, bom, tuple(mirrors), lines)


def _prune(d: Any) -> Any:
    if isinstance(d, dict):
        out = {k: _prune(v) for k, v in d.items()}
        return {k: v for k, v in out.items() if v != {}}
    return d


def _strip_managed(data: dict[str, Any]) -> dict[str, Any]:
    d = json.loads(json.dumps(data, default=str))
    server = d.get("server", {})
    for key in ("api", "admin_api"):
        for k in ("enabled", "listen", "whitelist", "auth_header"):
            server.get(key, {}).pop(k, None)
    server.pop("proxy_protocol_trusted_cidrs", None)
    server.pop("listeners", None)
    d.get("general", {}).get("links", {}).pop("show", None)
    pruned: dict[str, Any] = _prune(d)
    return pruned


def _covers(entries: list[str], wanted: str) -> bool:
    want = ipaddress.ip_network(wanted, strict=False)
    return any(
        e_net.version == want.version and want.subnet_of(e_net)  # type: ignore[arg-type]
        for e_net in (ipaddress.ip_network(e, strict=False) for e in entries)
    )


@given(docs())
@PROP
def test_patch_is_exact_for_random_files(doc: Doc) -> None:
    result = patch(doc.text, doc.mirrors)
    old, new = (
        tomllib.loads(doc.text.removeprefix("﻿")),
        tomllib.loads(result.new_text.removeprefix("﻿")),
    )
    alias = "admin_api" if "admin_api" in old.get("server", {}) else "api"
    api = new["server"][alias]
    assert api["enabled"] is True
    assert api["listen"] == "0.0.0.0:9091"
    assert api["auth_header"] == ""
    old_api = old.get("server", {}).get(alias, {})
    assert api.get("read_only") == old_api.get("read_only")
    old_wl = old_api.get("whitelist", [])
    assert api["whitelist"][: len(old_wl)] == old_wl
    for ours in OURS:
        assert _covers(api["whitelist"], ours)
    assert new["general"]["links"]["show"] == []
    assert _strip_managed(new) == _strip_managed(old)

    server = new["server"]
    old_server = old.get("server", {})
    if doc.mirrors:
        cidrs = server["proxy_protocol_trusted_cidrs"]
        old_cidrs = old_server.get("proxy_protocol_trusted_cidrs", [])
        assert cidrs[: len(old_cidrs)] == old_cidrs
        for ip in doc.mirrors:
            assert _covers(cidrs, f"{ip}/{ipaddress.ip_address(ip).max_prefixlen}")
        old_listeners = old_server.get("listeners", [])
        assert server["listeners"][: len(old_listeners)] == old_listeners
        mirror = [li for li in server["listeners"] if li.get("port") == 8443]
        assert mirror
        assert all(li["proxy_protocol"] is True for li in mirror)
        if not old_listeners:
            assert server["listeners"][0] == {
                "ip": "0.0.0.0",
                "port": old_server.get("port", 443),
                "proxy_protocol": False,
            }
    else:
        assert server.get("listeners") == old_server.get("listeners")
        assert server.get("proxy_protocol_trusted_cidrs") == old_server.get(
            "proxy_protocol_trusted_cidrs"
        )

    # every unmanaged line survives, in order
    new_lines = [ln.removeprefix("\ufeff").rstrip("\r") for ln in result.new_text.split("\n")]
    pos = 0
    for text, managed in doc.lines:
        if managed:
            continue
        while pos < len(new_lines) and new_lines[pos] != text:
            pos += 1
        assert pos < len(new_lines), text
        pos += 1

    if doc.bom:
        assert result.new_text.startswith("﻿")
    if doc.eol == "\r\n":
        assert "\n" not in result.new_text.replace("\r\n", "")


@given(docs())
@PROP
def test_patching_twice_is_a_noop_for_random_files(doc: Doc) -> None:
    once = patch(doc.text, doc.mirrors)
    twice = patch(once.new_text, doc.mirrors)
    assert twice.new_text == once.new_text
    assert twice.changes == []
    assert twice.old_sha256 == twice.new_sha256 == once.new_sha256


@given(docs())
@PROP
def test_scanner_spans_agree_with_tomllib(doc: Doc) -> None:
    body = doc.text.removeprefix("﻿")
    data = tomllib.loads(body)
    seen_aot: dict[tuple[str, ...], int] = {}
    for block in _Scanner(body).scan():
        node: Any = data
        if block.kind == "aot":
            idx = seen_aot.get(block.path, 0)
            seen_aot[block.path] = idx + 1
        for key in block.path:
            node = node[key]
        if block.kind == "aot":
            node = node[seen_aot[block.path] - 1]
        for kv in block.kvs:
            value = node
            for key in kv.path:
                value = value[key]
            snippet = body[kv.value_start : kv.value_end]
            assert tomllib.loads(f"v = {snippet}")["v"] == value
            assert body[kv.value_end : kv.line_end].strip(" \t\r\n").startswith(("", "#"))
            if kv.array is not None:
                assert body[kv.array.open_pos] == "["
                assert body[kv.array.close_pos] == "]"


def test_generator_covers_the_interesting_shapes() -> None:
    """A smoke test on the generator itself: it must be able to produce each managed shape."""
    seen: set[str] = set()

    @given(docs())
    @settings(
        max_examples=300,
        deadline=None,
        derandomize=True,
        suppress_health_check=[HealthCheck.too_slow],
    )
    def collect(doc: Doc) -> None:
        for marker, tag in (
            ("admin_api", "alias"),
            ("\r\n", "crlf"),
            ("﻿", "bom"),
            ('"enabled"', "quoted-key"),
            ("[[server.listeners]]", "aot"),
            ("proxy_protocol_trusted_cidrs", "cidrs"),
            ("# interleaved comment", "multiline-array"),
        ):
            if marker in doc.text:
                seen.add(tag)
        if not doc.text.endswith(("\n", "\r\n")):
            seen.add("no-final-eol")

    collect()
    assert seen >= {
        "alias",
        "crlf",
        "bom",
        "quoted-key",
        "aot",
        "cidrs",
        "multiline-array",
        "no-final-eol",
    }
