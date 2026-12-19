"""Per-mirror backend (``backend_host`` / ``backend_port``): domain rules, ``mirror_backend``,
migration 0003, the mirror example, the node config listeners and a node with only mirrors."""

from __future__ import annotations

import json
import sqlite3
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.db import migrate
from mtpanel.domain import entry_points as eps
from mtpanel.domain.errors import ValidationError
from mtpanel.domain.node_render import RenderedConfig, RenderError, render_node_config
from mtpanel.shadow.mirror import render_mirror_config
from tests.unit.test_domain_support import ACTOR, audit_rows, make_clock, make_entry, make_node
from tests.unit.test_node_render_support import API_AUTH, HUB, FakeMirror, FakeNode

NODE6 = "2001:db8:1::5"  # documentation range: counts as "public" here (not RFC 1918 / ULA)


def render(node: FakeNode | None = None, mirrors: list[FakeMirror] | None = None) -> RenderedConfig:
    return render_node_config(node or FakeNode(), mirrors or [], HUB, API_AUTH)


SETTINGS = Settings.model_validate({"env": "dev", "net": {"awg_subnets": ["10.99.3.0/24"]}})


async def mirror(session: AsyncSession, node_id: int, **extra: Any) -> Any:
    params: dict[str, Any] = {
        "kind": "mirror",
        "host": "front.example.net",
        "label": "Фронт",
        "mirror_source_ip": "10.99.3.222",
        "settings": SETTINGS,
    }
    params.update(extra)
    return await make_entry(session, node_id, **params)


# --- mirror_backend -----------------------------------------------------------------------


@dataclass
class Ep:
    backend_host: str | None = None
    backend_port: int | None = None


@dataclass
class N:
    public_ipv4: str = "8.8.8.8"
    mirror_listen_port: int = 8443


@pytest.mark.parametrize(
    ("ep", "node", "expected"),
    [
        (Ep(), N(), ("8.8.8.8", 8443)),
        (Ep("10.99.3.1", 8444), N(), ("10.99.3.1", 8444)),
        (Ep("10.99.3.1"), N(), ("10.99.3.1", 8443)),
        (Ep(None, 8444), N(), ("8.8.8.8", 8444)),
        (Ep("8.8.8.8", None), N(mirror_listen_port=9443), ("8.8.8.8", 9443)),
        (Ep("", 0), N(), ("8.8.8.8", 8443)),
    ],
)
def test_mirror_backend_table(ep: Ep, node: N, expected: tuple[str, int]) -> None:
    assert eps.mirror_backend(ep, node) == expected


# --- domain validation matrix -------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "ok"),
    [
        (None, True),
        ("", True),
        ("8.8.8.8", True),  # the node's own public address
        ("::ffff:8.8.8.8", True),  # IPv4-mapped is unwrapped
        (NODE6, True),  # the node's public IPv6
        ("10.99.3.1", True),  # private, inside allowed subnets
        ("10.99.3.254", True),
        ("10.99.4.1", False),  # private, outside allowed subnets
        ("192.168.1.1", False),
        ("172.16.0.1", False),
        ("fd00::1", False),  # ULA, never inside the (IPv4) allowed subnets
        ("1.1.1.1", False),  # public but not the node's
        ("127.0.0.1", False),
        ("::1", False),
        ("169.254.1.1", False),
        ("fe80::1", False),
        ("224.0.0.1", False),
        ("0.0.0.0", False),  # noqa: S104
        ("front.example.net", False),  # a hostname
        ("8.8.8.8:8444", False),
        ("10.99.3.1%eth0", False),
    ],
)
async def test_backend_host_matrix(session: AsyncSession, host: str | None, ok: bool) -> None:
    from mtpanel.db.models import Node

    n = await make_node(session)
    row = await session.get(Node, n.id)
    assert row is not None
    row.public_ipv6 = NODE6
    await session.flush()
    if ok:
        entry = await mirror(session, n.id, backend_host=host)
        assert (entry.backend_host is None) == (host in (None, ""))
    else:
        with pytest.raises(ValidationError) as info:
            await mirror(session, n.id, backend_host=host)
        assert info.value.field == "backend_host"


async def test_backend_host_is_stored_normalised(session: AsyncSession) -> None:
    n = await make_node(session)
    entry = await mirror(session, n.id, backend_host=" 10.99.3.1 ", backend_port=8444)
    assert (entry.backend_host, entry.backend_port) == ("10.99.3.1", 8444)
    (row,) = await audit_rows(session, "entry_point.create")
    diff = json.loads(row.diff_json or "")
    assert (diff["backend_host"], diff["backend_port"]) == ("10.99.3.1", 8444)


@pytest.mark.parametrize(
    ("port", "ok"),
    [
        (None, True),
        ("", True),
        (1, True),
        (8444, True),
        (65535, True),
        (0, False),
        (65536, False),
        (-1, False),
        (True, False),
        ("abc", False),
    ],
)
async def test_backend_port_boundaries(session: AsyncSession, port: Any, ok: bool) -> None:
    n = await make_node(session)
    if ok:
        entry = await mirror(session, n.id, backend_port=port)
        assert entry.backend_port == (port if isinstance(port, int) else None)
    else:
        with pytest.raises(ValidationError) as info:
            await mirror(session, n.id, backend_port=port)
        assert info.value.field == "backend_port"


@pytest.mark.parametrize(
    ("kind", "extra", "field"),
    [
        ("direct", {"backend_host": "8.8.8.8"}, "backend_host"),
        ("direct", {"backend_port": 8444}, "backend_port"),
        ("direct", {"backend_host": "8.8.8.8", "backend_port": 8444}, "backend_host"),
        ("direct", {}, None),
        ("mirror", {}, None),
    ],
)
async def test_backend_only_for_mirrors(
    session: AsyncSession, kind: str, extra: dict[str, Any], field: str | None
) -> None:
    n = await make_node(session)
    params: dict[str, Any] = {"kind": kind, "settings": SETTINGS, **extra}
    if kind == "mirror":
        params["mirror_source_ip"] = "10.99.3.222"
    if field is None:
        await make_entry(session, n.id, **params)
        return
    with pytest.raises(ValidationError, match="mirror") as info:
        await make_entry(session, n.id, **params)
    assert info.value.field == field


async def test_private_backend_needs_settings(session: AsyncSession) -> None:
    n = await make_node(session)
    with pytest.raises(ValueError, match="settings"):
        await mirror(session, n.id, backend_host="10.99.3.1", settings=None)


async def test_update_sets_clears_and_audits(session: AsyncSession) -> None:
    n = await make_node(session)
    entry = await mirror(session, n.id)
    updated = await eps.update_entry_point(
        session,
        entry.id,
        actor=ACTOR,
        settings=SETTINGS,
        clock=make_clock(),
        backend_host="10.99.3.1",
        backend_port=8444,
    )
    assert (updated.backend_host, updated.backend_port) == ("10.99.3.1", 8444)
    (row,) = await audit_rows(session, "entry_point.update")
    assert json.loads(row.diff_json or "")["backend_port"] == {"from": None, "to": 8444}
    cleared = await eps.update_entry_point(
        session,
        entry.id,
        actor=ACTOR,
        settings=SETTINGS,
        clock=make_clock(),
        backend_host="",
        backend_port=None,
    )
    assert (cleared.backend_host, cleared.backend_port) == (None, None)


async def test_update_refuses_backend_on_direct_and_kind_switch(session: AsyncSession) -> None:
    n = await make_node(session)
    direct = await make_entry(session, n.id)
    with pytest.raises(ValidationError) as info:
        await eps.update_entry_point(
            session, direct.id, actor=ACTOR, settings=SETTINGS, backend_port=8444
        )
    assert info.value.field == "backend_port"
    entry = await mirror(session, n.id, host="f2.example.net", backend_port=8444)
    with pytest.raises(ValidationError) as info2:
        await eps.update_entry_point(
            session,
            entry.id,
            actor=ACTOR,
            settings=SETTINGS,
            kind="direct",
            mirror_source_ip=None,
        )
    assert info2.value.field == "backend_port"


async def test_update_rechecks_a_private_backend_against_the_new_node(
    session: AsyncSession,
) -> None:
    a = await make_node(session)
    b = await make_node(session, name="node-b", public_ipv4="1.1.1.1", awg_ip="10.66.0.12")
    entry = await mirror(session, a.id, backend_host="8.8.8.8")
    with pytest.raises(ValidationError) as info:
        await eps.update_entry_point(
            session, entry.id, actor=ACTOR, settings=SETTINGS, node_id=b.id
        )
    assert info.value.field == "backend_host"


async def test_list_rows_carry_the_effective_backend(session: AsyncSession) -> None:
    n = await make_node(session, mirror_listen_port=9443)
    await make_entry(session, n.id)
    await mirror(session, n.id)
    await mirror(session, n.id, host="f2.example.net", backend_host="10.99.3.1", backend_port=8444)
    rows = await eps.list_entry_points(session)
    assert [r.effective_backend for r in rows] == [None, ("8.8.8.8", 9443), ("10.99.3.1", 8444)]


# --- migration 0002 -> 0003 ----------------------------------------------------------------


def test_migration_0003_keeps_rows_and_adds_nullable_columns(tmp_path: Path) -> None:
    from mtpanel.db.engine import create_empty_database

    path = tmp_path / "old.db"
    create_empty_database(path)
    migrate.upgrade(path, "0002")
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO nodes(name, status, public_ipv4, awg_ip, tls_domain, created_at, updated_at)"
        " VALUES ('n', 'new', '8.8.8.8', '10.66.0.11', 'a.example.com', 1, 1)"
    )
    conn.execute(
        "INSERT INTO entry_points(node_id, kind, label, host, port, tls_domain, mirror_source_ip,"
        " created_at, updated_at) VALUES (1, 'mirror', 'm', 'm.example.net', 443, 'a.example.com',"
        " '203.0.113.7', 1, 1)"
    )
    conn.commit()
    conn.close()
    assert migrate.current_revision(path) == "0002"

    migrate.upgrade(path)

    assert migrate.current_revision(path) == migrate.head_revision()
    migrate.assert_schema_at_head(path)
    conn = sqlite3.connect(path)
    try:
        cols = {r[1]: (r[2], r[3]) for r in conn.execute("PRAGMA table_info(entry_points)")}
        assert cols["backend_host"] == ("TEXT", 0)
        assert cols["backend_port"] == ("INTEGER", 0)
        assert conn.execute(
            "SELECT label, mirror_source_ip, backend_host, backend_port FROM entry_points"
        ).fetchall() == [("m", "203.0.113.7", None, None)]
    finally:
        conn.close()


# --- the mirror example --------------------------------------------------------------------


def _server_line(text: str, prefix: str) -> str:
    (line,) = [ln.strip() for ln in text.splitlines() if ln.strip().startswith(prefix)]
    return line


@pytest.mark.parametrize(
    ("kw", "haproxy", "nginx"),
    [
        (
            {},
            "server node 198.51.100.20:8443 send-proxy-v2 check check-send-proxy inter 10s "
            "fall 3 rise 2",
            "proxy_pass 198.51.100.20:8443;",
        ),
        (
            {"backend_host": "10.99.3.1", "backend_port": 8444},
            "server node 10.99.3.1:8444 send-proxy-v2 check check-send-proxy inter 10s "
            "fall 3 rise 2",
            "proxy_pass 10.99.3.1:8444;",
        ),
        (
            {"backend_host": "10.99.3.1"},
            "server node 10.99.3.1:8443 send-proxy-v2 check check-send-proxy inter 10s "
            "fall 3 rise 2",
            "proxy_pass 10.99.3.1:8443;",
        ),
        (
            {"backend_port": 8444},
            "server node 198.51.100.20:8444 send-proxy-v2 check check-send-proxy inter 10s "
            "fall 3 rise 2",
            "proxy_pass 198.51.100.20:8444;",
        ),
        (
            {"backend_host": "2001:db8::5", "backend_port": 8444},
            "server node [2001:db8::5]:8444 send-proxy-v2 check check-send-proxy inter 10s "
            "fall 3 rise 2",
            "proxy_pass [2001:db8::5]:8444;",
        ),
    ],
)
def test_mirror_example_backend_line(kw: dict[str, Any], haproxy: str, nginx: str) -> None:
    base: dict[str, Any] = {"node_public_ipv4": "198.51.100.20", "mirror_listen_port": 8443}
    assert _server_line(render_mirror_config("haproxy", **base, **kw), "server node") == haproxy
    assert _server_line(render_mirror_config("nginx", **base, **kw), "proxy_pass") == nginx


@pytest.mark.parametrize("host", ["", "front.example.net", "0.0.0.0", "127.0.0.1", "::1"])  # noqa: S104
def test_mirror_example_refuses_a_bad_backend_host(host: str) -> None:
    with pytest.raises(ValueError, match="backend_host"):
        render_mirror_config(
            "haproxy", node_public_ipv4="198.51.100.20", mirror_listen_port=8443, backend_host=host
        )


@pytest.mark.parametrize("port", [0, 65536, True])
def test_mirror_example_refuses_a_bad_backend_port(port: Any) -> None:
    with pytest.raises(ValueError, match="backend_port"):
        render_mirror_config(
            "nginx", node_public_ipv4="198.51.100.20", mirror_listen_port=8443, backend_port=port
        )


# --- node config listeners -----------------------------------------------------------------


def _listeners(text: str) -> list[dict[str, Any]]:
    return tomllib.loads(text)["server"]["listeners"]


def test_render_no_mirrors_has_only_the_direct_listener() -> None:
    (only,) = _listeners(render().root_toml)
    assert only["port"] == 443
    assert only["proxy_protocol"] is False


def test_render_default_mirrors_share_one_wildcard_listener() -> None:
    text = render(mirrors=[FakeMirror(), FakeMirror("198.51.100.8")]).root_toml
    assert _listeners(text)[1:] == [{"ip": "0.0.0.0", "port": 8443, "proxy_protocol": True}]  # noqa: S104


def test_render_tunnel_mirror_binds_the_tunnel_address_on_8444() -> None:
    m = FakeMirror("10.99.3.222", backend_host="10.99.3.1", backend_port=8444)
    doc = tomllib.loads(render(mirrors=[m]).root_toml)
    assert doc["server"]["listeners"][1:] == [
        {"ip": "10.99.3.1", "port": 8444, "proxy_protocol": True}
    ]
    assert doc["server"]["proxy_protocol_trusted_cidrs"] == ["10.99.3.222/32"]


def test_render_public_backend_address_binds_every_address() -> None:
    m = FakeMirror(backend_host="198.51.100.5", backend_port=9443)
    node = FakeNode(public_ipv4="198.51.100.5")
    assert _listeners(render(node, [m]).root_toml)[1] == {
        "ip": "0.0.0.0",  # noqa: S104
        "port": 9443,
        "proxy_protocol": True,
    }


def test_render_two_different_backends_give_two_blocks_in_a_stable_order() -> None:
    a = FakeMirror("10.99.3.222", backend_host="10.99.3.1", backend_port=8444)
    b = FakeMirror("10.99.5.221", backend_host="10.99.5.1", backend_port=8444)
    c = FakeMirror("198.51.100.9", tls_domain="c.example.org")  # the default
    first = render(mirrors=[c, b, a]).root_toml
    assert render(mirrors=[a, c, b]).root_toml == first
    assert [(x["ip"], x["port"]) for x in _listeners(first)[1:]] == [
        ("0.0.0.0", 8443),  # noqa: S104
        ("10.99.3.1", 8444),
        ("10.99.5.1", 8444),
    ]


def test_render_a_retired_mirror_adds_no_listener() -> None:
    m = FakeMirror("10.99.3.222", backend_host="10.99.3.1", backend_port=8444, retired_at=5)
    assert len(_listeners(render(mirrors=[m]).root_toml)) == 1


def test_render_a_node_with_only_tunnel_mirrors_is_valid() -> None:
    m = FakeMirror("10.99.3.222", backend_host="10.99.3.1", backend_port=8444)
    cfg = render(FakeNode(mirror_listen_port=8443), [m])
    assert "10.99.3.1" in cfg.root_toml


@pytest.mark.parametrize(
    "mirrors",
    [
        [FakeMirror(backend_host="10.99.3.1", backend_port=443)],  # the direct port
        [FakeMirror(backend_host="10.99.3.1", backend_port=9091)],  # the API port
        [FakeMirror(backend_host="127.0.0.1")],
        [FakeMirror(backend_host="front.example.net")],
        [FakeMirror(backend_port=70000)],
        [  # one port on every address and on a tunnel address
            FakeMirror("198.51.100.8", backend_port=8444),
            FakeMirror("10.99.3.222", backend_host="10.99.3.1", backend_port=8444),
        ],
    ],
)
def test_render_refuses_conflicting_or_bad_backends(mirrors: list[FakeMirror]) -> None:
    with pytest.raises(RenderError):
        render(mirrors=mirrors)
