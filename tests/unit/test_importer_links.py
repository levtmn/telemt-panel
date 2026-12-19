"""``--links-file``: parsing, planning, verification, sync, and the stdin input of the importer."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from typer.testing import CliRunner

from mtpanel.cli_cmds import importer as importer_cmd
from mtpanel.cli_cmds import shadow as shadow_cmd
from mtpanel.config import Settings
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.db.models import AuditLog, EntryPoint, Node
from mtpanel.domain import entry_points as entry_points_domain
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.entry_points import SAMPLE_SECRET
from mtpanel.importer import ImportApplyError, render_json, render_text, run_dry_run, run_sync
from mtpanel.importer.linksfile import parse_links_text
from mtpanel.importer.linksync import _compare, _Effective
from mtpanel.timeutil import FakeClock
from tests.unit.test_importer_support import (
    NOW,
    SECRET_A,
    SECRET_B,
    assert_no_secrets,
    dump_tables,
    load_text,
    options,
    table_count,
    telemt_text,
)

Sm = async_sessionmaker[AsyncSession]
runner = CliRunner()

DIRECT = """
[[links]]
label = "Node A (direct)"
host = "192.0.2.10"
tls_domain = "www.example.com"
node = "node-a"
kind = "direct"
"""
MIRROR = """
[[links]]
label = "Front 1"
host = "198.51.100.20"
port = 443
tls_domain = "www.example.com"
node = "node-a"
kind = "mirror"
mirror_source_ip = "203.0.113.30"
backend_host = "10.99.3.1"
backend_port = 8444
"""
GOOD = DIRECT + MIRROR


def cfg() -> Settings:
    return Settings(env="dev", net={"awg_subnets": ["10.99.3.0/24"]})  # type: ignore[arg-type]


def legacy_for(tmp_path: Path) -> Any:
    return load_text(tmp_path, telemt_text({"alice": SECRET_A, "bob": SECRET_B}))


async def make_node(sm: Sm, name: str = "node-a", awg_ip: str = "10.66.0.15") -> int:
    async with write_tx(sm) as session:
        node = await nodes_domain.create_node(
            session,
            actor="cli",
            name=name,
            public_ipv4="8.8.8.8",
            awg_ip=awg_ip,
            tls_domain="www.example.com",
            settings=cfg(),
            clock=FakeClock(NOW),
        )
        return node.id


async def entries(sm: Sm, *, retired: bool = False) -> list[EntryPoint]:
    async with sm() as session:
        stmt = select(EntryPoint).order_by(EntryPoint.sort_order, EntryPoint.id)
        rows = list(await session.scalars(stmt))
    return [r for r in rows if (r.retired_at is not None) == retired]


def opts(text: str, **changes: Any) -> Any:
    return options(links_file=parse_links_text(text), **changes)


# --- parsing ---------------------------------------------------------------------------------


def test_a_valid_file_is_parsed_with_defaults_and_normalisation() -> None:
    parsed = parse_links_text(GOOD.replace("192.0.2.10", " 192.0.2.10 ").replace("www", "WWW"))
    assert parsed.ok, parsed.problems
    direct, mirror = parsed.specs
    assert (direct.host, direct.port, direct.tls_domain) == ("192.0.2.10", 443, "www.example.com")
    assert (direct.sort_order, direct.in_links) == (10, True)  # position * 10, visible
    assert (mirror.sort_order, mirror.kind) == (20, "mirror")
    assert (mirror.mirror_source_ip, mirror.backend_host, mirror.backend_port) == (
        "203.0.113.30",
        "10.99.3.1",
        8444,
    )


def _bad(**fields: str) -> str:
    base = {
        "label": '"L"',
        "host": '"192.0.2.10"',
        "tls_domain": '"www.example.com"',
        "node": '"node-a"',
        "kind": '"direct"',
    }
    base.update(fields)
    return "[[links]]\n" + "".join(f"{k} = {v}\n" for k, v in base.items() if v != "-")


REJECTS = [
    ("not toml", "this is = = not toml", "not valid TOML"),
    ("empty file", "", "no [[links]]"),
    ("links not a list", 'links = "x"', "array of tables"),
    ("unknown top level", "x = 1\n" + GOOD, "unknown top-level key 'x'"),
    ("unknown key", _bad(color='"red"'), "unknown key 'color'"),
    ("missing label", _bad(label="-"), "'label' is required"),
    ("missing host", _bad(host="-"), "'host' is required"),
    ("missing tls_domain", _bad(tls_domain="-"), "'tls_domain' is required"),
    ("missing node", _bad(node="-"), "'node' is required"),
    ("missing kind", _bad(kind="-"), "'kind' is required"),
    ("empty label", _bad(label='"  "'), "'label' must be"),
    ("long label", _bad(label='"' + "x" * 65 + '"'), "'label' must be"),
    ("label not text", _bad(label="5"), "'label' must be"),
    ("host not an address", _bad(host='"not a host!"'), "'host' must be"),
    ("host loopback", _bad(host='"127.0.0.1"'), "'host' must be"),
    ("host unspecified", _bad(host='"0.0.0.0"'), "'host' must be"),
    ("port zero", _bad(port="0"), "'port' must be"),
    ("port too large", _bad(port="70000"), "'port' must be"),
    ("port as text", _bad(port='"443"'), "'port' must be"),
    ("port bool", _bad(port="true"), "'port' must be"),
    ("tls domain single label", _bad(tls_domain='"localhost"'), "'tls_domain' must be"),
    ("tls domain with underscore", _bad(tls_domain='"a_b.example.com"'), "'tls_domain' must be"),
    ("node not a slug", _bad(node='"Node A"'), "'node' must be"),
    ("kind unknown", _bad(kind='"relay"'), "'kind' must be"),
    ("sort order text", _bad(sort_order='"1"'), "'sort_order' must be"),
    ("in_links text", _bad(in_links='"yes"'), "'in_links' must be"),
    ("direct with source ip", _bad(mirror_source_ip='"203.0.113.30"'), "only for kind"),
    ("direct with backend host", _bad(backend_host='"10.99.3.1"'), "only for kind"),
    ("direct with backend port", _bad(backend_port="8444"), "only for kind"),
    ("mirror without source ip", _bad(kind='"mirror"'), "needs 'mirror_source_ip'"),
    (
        "mirror source ip not an address",
        _bad(kind='"mirror"', mirror_source_ip='"front"'),
        "'mirror_source_ip' must be",
    ),
    (
        "mirror source ip loopback",
        _bad(kind='"mirror"', mirror_source_ip='"127.0.0.1"'),
        "'mirror_source_ip' must be",
    ),
    (
        "mirror backend port zero",
        _bad(kind='"mirror"', mirror_source_ip='"203.0.113.30"', backend_port="0"),
        "'backend_port' must be",
    ),
    (
        "mirror backend port text",
        _bad(kind='"mirror"', mirror_source_ip='"203.0.113.30"', backend_port='"8444"'),
        "'backend_port' must be",
    ),
    (
        "mirror backend host blank",
        _bad(kind='"mirror"', mirror_source_ip='"203.0.113.30"', backend_host='" "'),
        "'backend_host' must be",
    ),
    (
        "duplicate host and port",
        DIRECT + DIRECT.replace("Node A (direct)", "Again"),
        "already used by link #1",
    ),
    (
        "duplicate after normalisation",
        DIRECT + DIRECT.replace("192.0.2.10", "192.0.2.10 ").replace('"Node A', '"Other'),
        "already used by link #1",
    ),
]


@pytest.mark.parametrize(("name", "text", "expected"), REJECTS, ids=[r[0] for r in REJECTS])
def test_links_file_rejects(name: str, text: str, expected: str) -> None:
    parsed = parse_links_text(text)
    assert not parsed.ok, name
    assert any(expected in problem for problem in parsed.problems), parsed.problems


def test_a_same_address_on_another_port_is_not_a_duplicate() -> None:
    assert parse_links_text(
        DIRECT + DIRECT.replace('node = "node-a"', 'node = "n"') + "port = 8443\n"
    )


def test_two_names_on_one_front_address_are_two_links() -> None:
    second = DIRECT.replace("Node A (direct)", "Second name").replace(
        "www.example.com", "other.example.com"
    )
    parsed = parse_links_text(DIRECT + second)
    assert parsed.ok, parsed.problems
    assert [(s.host, s.port, s.tls_domain) for s in parsed.specs] == [
        ("192.0.2.10", 443, "www.example.com"),
        ("192.0.2.10", 443, "other.example.com"),
    ]


def test_the_same_host_port_and_domain_in_another_case_is_a_duplicate() -> None:
    again = DIRECT.replace("Node A (direct)", "Again").replace("www.example.com", "WWW.Example.com")
    parsed = parse_links_text(DIRECT + again)
    assert not parsed.ok
    assert any(
        "with TLS domain www.example.com is already used by link #1" in p for p in parsed.problems
    ), parsed.problems


def test_every_problem_is_reported_at_once() -> None:
    text = (
        'x = 1\n[[links]]\nlabel = "A"\nhost = "nope!"\nport = 0\ntls_domain = "bad"\n'
        'node = "N N"\nkind = "relay"\ncolor = 1\n' + DIRECT + DIRECT
    )
    parsed = parse_links_text(text)
    joined = "\n".join(parsed.problems)
    for expected in (
        "unknown top-level key 'x'",
        "'host' must be",
        "'port' must be",
        "'tls_domain' must be",
        "'node' must be",
        "'kind' must be",
        "unknown key 'color'",
        "already used by link #2",
    ):
        assert expected in joined
    assert len(parsed.problems) >= 8


# --- planning, dry run, sync -------------------------------------------------------------------


async def test_dry_run_changes_nothing_and_reports_the_plan(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await make_node(sessionmaker)
    before = await dump_tables(sessionmaker)
    result = await run_dry_run(sessionmaker, legacy_for(tmp_path), cfg(), opts(GOOD))
    assert await dump_tables(sessionmaker) == before
    sync = result.link_sync
    assert sync is not None
    assert [i.action for i in sync.items] == ["create", "create"]
    assert sync.pending_changes == 2
    assert result.verification.status == "identical"
    assert result.verification.source == "links_file"
    text = render_text(result)
    assert "DRY RUN" in text
    assert "link #1 Node A (direct) 192.0.2.10:443 [direct, node node-a]: create" in text
    assert "link #2 Front 1 198.51.100.20:443 [mirror, node node-a]: create" in text
    assert "result: IDENTICAL" in text
    report = json.loads(render_json(result))
    assert report["links_file"]["pending_changes"] == 2
    assert report["link_verification"]["source"] == "links_file"
    assert_no_secrets(text, render_json(result))


async def test_a_dry_run_reports_unknown_nodes_and_bad_backends_with_all_problems(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await make_node(sessionmaker)
    text = (
        DIRECT.replace("node-a", "ghost")
        + MIRROR.replace("10.99.3.1", "10.9.9.9")  # a private address outside the tunnel subnets
        + MIRROR.replace("198.51.100.20", "198.51.100.21").replace("10.99.3.1", "172.31.0.1")
    )
    result = await run_dry_run(sessionmaker, legacy_for(tmp_path), cfg(), opts(text))
    sync = result.link_sync
    assert sync is not None
    problems = "\n".join(sync.problems)
    assert "node 'ghost' does not exist" in problems
    assert problems.count("'backend_host' must be") == 2
    assert result.exit_code == 1
    assert result.verification.status == "not_checked"
    assert "PROBLEM:" in render_text(result)
    assert await table_count(sessionmaker, "entry_points") == 0


async def test_a_removed_node_is_a_problem(sessionmaker: Sm, tmp_path: Path) -> None:
    node_id = await make_node(sessionmaker)
    async with write_tx(sessionmaker) as session:
        node = await session.get(Node, node_id)
        assert node is not None
        node.status = "removed"
    result = await run_dry_run(sessionmaker, legacy_for(tmp_path), cfg(), opts(DIRECT))
    assert result.link_sync is not None
    assert any("is removed" in p for p in result.link_sync.problems)


async def test_sync_creates_the_entry_points_through_the_domain(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await make_node(sessionmaker)
    result = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(GOOD))
    assert result.refused is None
    assert result.link_applied is not None
    assert (result.link_applied.created, result.link_applied.updated) == (2, 0)
    rows = await entries(sessionmaker)
    assert [(r.kind, r.host, r.port, r.tls_domain, r.sort_order, r.in_links) for r in rows] == [
        ("direct", "192.0.2.10", 443, "www.example.com", 10, True),
        ("mirror", "198.51.100.20", 443, "www.example.com", 20, True),
    ]
    mirror = rows[1]
    assert (mirror.mirror_source_ip, mirror.backend_host, mirror.backend_port) == (
        "203.0.113.30",
        "10.99.3.1",
        8444,
    )
    assert rows[0].label == "Node A (direct)"
    async with sessionmaker() as session:
        creates = list(
            await session.scalars(select(AuditLog).where(AuditLog.action == "entry_point.create"))
        )
        links = await entry_points_domain.preview_links(session)
    assert len(creates) == 2
    assert {row.actor for row in creates} == {"import"}
    assert [(link.host, link.port) for link in links] == [
        ("192.0.2.10", 443),
        ("198.51.100.20", 443),
    ]


async def test_a_second_sync_changes_nothing(sessionmaker: Sm, tmp_path: Path) -> None:
    await make_node(sessionmaker)
    legacy = legacy_for(tmp_path)
    await run_sync(sessionmaker, legacy, cfg(), opts(GOOD))
    before = await dump_tables(sessionmaker)
    again = await run_sync(sessionmaker, legacy, cfg(), opts(GOOD))
    assert again.refused is None
    assert again.link_applied is not None
    assert not again.link_applied.changed
    assert again.link_sync is not None
    assert again.link_sync.pending_changes == 0
    assert [i.action for i in again.link_sync.items] == ["unchanged", "unchanged"]
    assert await dump_tables(sessionmaker) == before
    assert "nothing to change" in render_text(again)


async def test_sync_creates_two_names_on_one_front_address(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await make_node(sessionmaker)
    second = DIRECT.replace("Node A (direct)", "Second name").replace(
        "www.example.com", "other.example.com"
    )
    text = DIRECT + second
    result = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(text))
    assert result.refused is None
    assert result.link_applied is not None
    assert result.link_applied.created == 2
    assert [(r.host, r.port, r.tls_domain) for r in await entries(sessionmaker)] == [
        ("192.0.2.10", 443, "www.example.com"),
        ("192.0.2.10", 443, "other.example.com"),
    ]
    again = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(text))
    assert again.link_sync is not None
    assert [i.action for i in again.link_sync.items] == ["unchanged", "unchanged"]
    assert again.link_sync.pending_changes == 0
    assert again.verification.status == "identical"


async def test_a_changed_tls_domain_is_a_new_entry_point_and_the_old_one_an_extra(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await make_node(sessionmaker)
    await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(DIRECT))
    moved = DIRECT.replace("www.example.com", "other.example.com")
    kept = await run_dry_run(sessionmaker, legacy_for(tmp_path), cfg(), opts(moved))
    assert kept.link_sync is not None
    assert [i.action for i in kept.link_sync.items] == ["create"]
    assert [(e.tls_domain, e.action) for e in kept.link_sync.extras] == [
        ("www.example.com", "keep")
    ]
    assert kept.verification.status == "mismatch"  # the old one is still in the links
    done = await run_sync(
        sessionmaker, legacy_for(tmp_path), cfg(), opts(moved, retire_missing_links=True)
    )
    assert done.link_applied is not None
    assert (done.link_applied.created, done.link_applied.retired) == (1, 1)
    assert [r.tls_domain for r in await entries(sessionmaker)] == ["other.example.com"]


async def test_sync_updates_changed_entry_points_and_keeps_their_identity(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    node_id = await make_node(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await entry_points_domain.create_entry_point(
            session,
            actor="cli",
            node_id=node_id,
            kind="direct",
            label="old name",
            host="192.0.2.10",
            tls_domain="www.example.com",
            sort_order=500,
            in_links=False,
            clock=FakeClock(NOW),
        )
    [before] = await entries(sessionmaker)
    dry = await run_dry_run(sessionmaker, legacy_for(tmp_path), cfg(), opts(DIRECT))
    assert dry.link_sync is not None
    [item] = dry.link_sync.items
    assert item.action == "update"
    assert set(item.changes) == {"label", "sort_order", "in_links"}

    result = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(DIRECT))
    assert result.link_applied is not None
    assert result.link_applied.updated == 1
    [after] = await entries(sessionmaker)
    assert after.id == before.id
    assert (after.label, after.tls_domain, after.sort_order, after.in_links) == (
        "Node A (direct)",
        "www.example.com",
        10,
        True,
    )
    async with sessionmaker() as session:
        update = await session.scalar(
            select(AuditLog).where(AuditLog.action == "entry_point.update")
        )
    assert update is not None
    assert update.actor == "import"


async def test_an_entry_point_can_change_kind(sessionmaker: Sm, tmp_path: Path) -> None:
    await make_node(sessionmaker)
    await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(DIRECT))
    as_mirror = DIRECT.replace(
        'kind = "direct"', 'kind = "mirror"\nmirror_source_ip = "203.0.113.30"'
    )
    result = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(as_mirror))
    assert result.link_applied is not None
    assert result.link_applied.updated == 1
    [row] = await entries(sessionmaker)
    assert (row.kind, row.mirror_source_ip) == ("mirror", "203.0.113.30")
    back = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(DIRECT))
    assert back.link_applied is not None
    assert back.link_applied.updated == 1
    [row] = await entries(sessionmaker)
    assert (row.kind, row.mirror_source_ip, row.backend_host) == ("direct", None, None)


async def _with_stray_entry(sm: Sm) -> int:
    node_id = await make_node(sm)
    async with write_tx(sm) as session:
        stray = await entry_points_domain.create_entry_point(
            session,
            actor="cli",
            node_id=node_id,
            kind="direct",
            label="stray",
            host="203.0.113.99",
            tls_domain="www.example.com",
            sort_order=5,
            clock=FakeClock(NOW),
        )
        return stray.id


async def test_a_stray_entry_point_is_a_difference_and_never_retired_without_the_flag(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await _with_stray_entry(sessionmaker)
    before = await dump_tables(sessionmaker)
    result = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(GOOD))
    assert result.refused is not None
    assert "differences" in result.refused
    assert result.verification.status == "mismatch"
    assert any("extra" in d and "203.0.113.99" in d for d in result.verification.differences)
    assert result.link_sync is not None
    assert [(e.host, e.action) for e in result.link_sync.extras] == [("203.0.113.99", "keep")]
    assert await dump_tables(sessionmaker) == before  # nothing written
    assert result.exit_code == 1
    assert "--retire-missing-links retires it" in render_text(result)


async def test_a_stray_entry_point_that_is_hidden_is_not_a_difference(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    stray_id = await _with_stray_entry(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await entry_points_domain.update_entry_point(session, stray_id, actor="cli", in_links=False)
    result = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(GOOD))
    assert result.refused is None
    assert len(await entries(sessionmaker)) == 3
    assert result.link_applied is not None
    assert result.link_applied.retired == 0


async def test_retire_missing_links_retires_only_with_the_flag(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    stray_id = await _with_stray_entry(sessionmaker)
    dry = await run_dry_run(
        sessionmaker, legacy_for(tmp_path), cfg(), opts(GOOD, retire_missing_links=True)
    )
    assert dry.link_sync is not None
    assert [(e.host, e.action) for e in dry.link_sync.extras] == [("203.0.113.99", "retire")]
    assert dry.verification.status == "identical"  # the plan includes the retirement
    assert len(await entries(sessionmaker)) == 1  # a dry run changes nothing
    assert "will be retired: 203.0.113.99:443" in render_text(dry)

    result = await run_sync(
        sessionmaker, legacy_for(tmp_path), cfg(), opts(GOOD, retire_missing_links=True)
    )
    assert result.refused is None
    assert result.link_applied is not None
    assert (result.link_applied.created, result.link_applied.retired) == (2, 1)
    assert [r.host for r in await entries(sessionmaker)] == ["192.0.2.10", "198.51.100.20"]
    [retired] = await entries(sessionmaker, retired=True)
    assert retired.id == stray_id  # the row is kept, as the domain does
    async with sessionmaker() as session:
        audit = await session.scalar(
            select(AuditLog).where(AuditLog.action == "entry_point.retire")
        )
    assert audit is not None
    assert audit.actor == "import"
    again = await run_sync(
        sessionmaker, legacy_for(tmp_path), cfg(), opts(GOOD, retire_missing_links=True)
    )
    assert again.link_sync is not None
    assert again.link_sync.pending_changes == 0


async def test_a_sync_with_problems_is_refused_and_writes_nothing(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await make_node(sessionmaker)
    before = await dump_tables(sessionmaker)
    result = await run_sync(
        sessionmaker, legacy_for(tmp_path), cfg(), opts(DIRECT + DIRECT.replace("192.0.2.10", "x!"))
    )
    assert result.refused == "the links file has problems"
    assert result.applied is None
    assert await dump_tables(sessionmaker) == before


# --- verification: each class of difference ------------------------------------------------------


def _eff(
    host: str, port: int = 443, tls: str = "www.example.com", sort: int = 10, key: int = 1
) -> _Effective:
    return _Effective(host, port, tls, f"label {host}", sort, key)


def _specs(text: str = GOOD) -> Any:
    return parse_links_text(text).specs


def test_verification_identical() -> None:
    result = _compare(
        _specs(),
        [_eff("192.0.2.10", sort=10, key=1), _eff("198.51.100.20", sort=20, key=2)],
        SAMPLE_SECRET,
    )
    assert result.status == "identical"
    assert result.differences == ()
    assert result.order_ok


@pytest.mark.parametrize(
    ("effective", "fragment"),
    [
        ([_eff("192.0.2.10")], "missing: link #2 ('Front 1') 198.51.100.20:443"),
        (
            # another TLS domain on the same front is another entry point (and an extra one)
            [_eff("192.0.2.10"), _eff("198.51.100.20", tls="other.example.com", sort=20)],
            "missing: link #2 ('Front 1') 198.51.100.20:443",
        ),
        (
            [_eff("192.0.2.10"), _eff("198.51.100.20", tls="other.example.com", sort=20)],
            "extra: the panel would also give 198.51.100.20:443",
        ),
        (
            # the same entry point (the domain compares case-insensitively) with other link bytes
            [_eff("192.0.2.10"), _eff("198.51.100.20", tls="WWW.Example.com", sort=20)],
            "different: link #2 ('Front 1') 198.51.100.20:443: "
            "the panel link has TLS domain WWW.Example.com",
        ),
        (
            [_eff("192.0.2.10"), _eff("198.51.100.20", port=8443, sort=20)],
            # the same host on another port is another link
            "missing: link #2 ('Front 1') 198.51.100.20:443",
        ),
        (
            [_eff("192.0.2.10"), _eff("198.51.100.20", sort=20), _eff("203.0.113.5", sort=30)],
            "extra: the panel would also give 203.0.113.5:443",
        ),
        (
            [_eff("198.51.100.20", sort=5), _eff("192.0.2.10", sort=10)],
            "order: the file lists 192.0.2.10:443 (www.example.com), "
            "198.51.100.20:443 (www.example.com); the panel would give "
            "198.51.100.20:443 (www.example.com), 192.0.2.10:443 (www.example.com)",
        ),
    ],
    ids=[
        "missing",
        "other tls domain",
        "other tls domain extra",
        "tls case",
        "port",
        "extra",
        "order",
    ],
)
def test_verification_reports_each_difference(effective: list[_Effective], fragment: str) -> None:
    result = _compare(_specs(), effective, SAMPLE_SECRET)
    assert result.status == "mismatch"
    assert any(fragment in d for d in result.differences), result.differences


def test_a_hidden_link_of_the_file_is_not_expected_in_the_links() -> None:
    hidden = DIRECT + MIRROR.replace("port = 443", "port = 443\nin_links = false")
    result = _compare(_specs(hidden), [_eff("192.0.2.10")], SAMPLE_SECRET)
    assert result.status == "identical"
    assert result.legacy_link_count == 1


async def test_a_conflicting_sort_order_in_the_file_is_an_order_difference(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await make_node(sessionmaker)
    text = DIRECT + "sort_order = 50\n" + MIRROR + "sort_order = 40\n"
    result = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(text))
    assert result.refused is not None
    assert result.verification.order_ok is False
    assert any(d.startswith("order:") for d in result.verification.differences)
    assert await table_count(sessionmaker, "entry_points") == 0


# --- the "not for Russia" mark -----------------------------------------------------------------

MARKED_DIRECT = DIRECT + "ru_blocked = true\n"


def test_ru_blocked_is_parsed_and_defaults_to_false() -> None:
    plain, marked = parse_links_text(GOOD).specs, parse_links_text(MARKED_DIRECT + MIRROR).specs
    assert [s.ru_blocked for s in plain] == [False, False]
    assert [s.ru_blocked for s in marked] == [True, False]
    explicit = parse_links_text(DIRECT + "ru_blocked = false\n")
    assert explicit.ok
    assert explicit.specs[0].ru_blocked is False


@pytest.mark.parametrize("bad", ['"yes"', "1", "0", "[]"])
def test_ru_blocked_must_be_a_boolean(bad: str) -> None:
    parsed = parse_links_text(DIRECT + f"ru_blocked = {bad}\n")
    assert not parsed.ok
    assert any("'ru_blocked' must be true or false" in p for p in parsed.problems), parsed.problems


async def test_dry_run_shows_the_mark_and_the_sync_sets_it(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await make_node(sessionmaker)
    text = MARKED_DIRECT + MIRROR
    dry = await run_dry_run(sessionmaker, legacy_for(tmp_path), cfg(), opts(text))
    shown = render_text(dry)
    assert "[direct, node node-a, not for Russia]: create" in shown
    assert "[mirror, node node-a]: create" in shown  # unmarked: nothing is said
    links = json.loads(render_json(dry))["links_file"]["entries"]
    assert [item["ru_blocked"] for item in links] == [True, False]
    assert await table_count(sessionmaker, "entry_points") == 0
    result = await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(text))
    assert result.refused is None
    assert [(r.host, r.ru_blocked) for r in await entries(sessionmaker)] == [
        ("192.0.2.10", True),
        ("198.51.100.20", False),
    ]
    async with sessionmaker() as session:
        created = list(
            await session.scalars(select(AuditLog).where(AuditLog.action == "entry_point.create"))
        )
    assert [json.loads(row.diff_json or "")["ru_blocked"] for row in created] == [True, False]


async def test_a_second_sync_with_marks_changes_nothing(sessionmaker: Sm, tmp_path: Path) -> None:
    await make_node(sessionmaker)
    legacy = legacy_for(tmp_path)
    await run_sync(sessionmaker, legacy, cfg(), opts(MARKED_DIRECT + MIRROR))
    before = await dump_tables(sessionmaker)
    again = await run_sync(sessionmaker, legacy, cfg(), opts(MARKED_DIRECT + MIRROR))
    assert again.link_sync is not None
    assert [i.action for i in again.link_sync.items] == ["unchanged", "unchanged"]
    assert await dump_tables(sessionmaker) == before


async def test_the_mark_is_a_change_of_an_existing_entry_point(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await make_node(sessionmaker)
    legacy = legacy_for(tmp_path)
    await run_sync(sessionmaker, legacy, cfg(), opts(GOOD))
    dry = await run_dry_run(sessionmaker, legacy, cfg(), opts(MARKED_DIRECT + MIRROR))
    assert dry.link_sync is not None
    first, second = dry.link_sync.items
    assert (first.action, first.changes) == ("update", ("ru_blocked",))
    assert second.action == "unchanged"
    assert "update (ru_blocked)" in render_text(dry)
    result = await run_sync(sessionmaker, legacy, cfg(), opts(MARKED_DIRECT + MIRROR))
    assert result.link_applied is not None
    assert result.link_applied.updated == 1
    assert [r.ru_blocked for r in await entries(sessionmaker)] == [True, False]
    async with sessionmaker() as session:
        update = await session.scalar(
            select(AuditLog).where(AuditLog.action == "entry_point.update")
        )
    assert update is not None
    assert json.loads(update.diff_json or "") == {"ru_blocked": {"from": False, "to": True}}
    # and back: the file without the key clears the mark again
    cleared = await run_sync(sessionmaker, legacy, cfg(), opts(GOOD))
    assert cleared.link_applied is not None
    assert cleared.link_applied.updated == 1
    assert [r.ru_blocked for r in await entries(sessionmaker)] == [False, False]


async def test_verification_ignores_the_mark_but_respects_the_order(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    """The file lists the direct (marked) link first; users get it last, and that is identical."""
    await make_node(sessionmaker)
    result = await run_dry_run(
        sessionmaker, legacy_for(tmp_path), cfg(), opts(MARKED_DIRECT + MIRROR)
    )
    assert result.verification.status == "identical", result.verification.differences
    assert result.verification.order_ok
    # a panel that is already marked differently from the file gives no difference either: the
    # plan updates the mark, and the compared links are the ones after the plan
    await run_sync(sessionmaker, legacy_for(tmp_path), cfg(), opts(GOOD))
    again = await run_dry_run(
        sessionmaker, legacy_for(tmp_path), cfg(), opts(MARKED_DIRECT + MIRROR)
    )
    assert again.verification.status == "identical"


def test_compare_puts_both_sides_in_the_user_order() -> None:
    specs = _specs(MARKED_DIRECT + MIRROR)
    direct = _Effective("192.0.2.10", 443, "www.example.com", "d", 10, 1, True)
    front = _Effective("198.51.100.20", 443, "www.example.com", "f", 20, 2, False)
    # the panel lists the unmarked one first (what users get): identical to the file
    identical = _compare(specs, [front, direct], SAMPLE_SECRET)
    assert identical.status == "identical"
    # the panel giving the marked link first would be a real order difference
    swapped = _compare(specs, [direct, front], SAMPLE_SECRET)
    assert swapped.status == "mismatch"
    assert any(d.startswith("order:") for d in swapped.differences)
    # without the mark the file order is the order
    plain = _compare(_specs(), [direct, front], SAMPLE_SECRET)
    assert plain.status == "identical"


async def test_an_existing_marked_stray_entry_sorts_last_in_the_comparison(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    node_id = await make_node(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await entry_points_domain.create_entry_point(
            session,
            actor="cli",
            node_id=node_id,
            kind="direct",
            label="stray",
            host="203.0.113.99",
            tls_domain="www.example.com",
            sort_order=1,
            ru_blocked=True,
            clock=FakeClock(NOW),
        )
    result = await run_dry_run(sessionmaker, legacy_for(tmp_path), cfg(), opts(GOOD))
    assert result.verification.status == "mismatch"
    assert any(d.startswith("extra:") for d in result.verification.differences)
    assert (
        result.verification.order_ok
    )  # the stray one sorts last (marked): the order of the file holds


# --- the command line ---------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _frozen_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(importer_cmd, "_clock", lambda: FakeClock(NOW))
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)


def _cli_db(migrated_db_path: Path) -> Path:
    async def go() -> None:
        engine = make_engine(migrated_db_path)
        try:
            await make_node(make_sessionmaker(engine), "node-a")
        finally:
            await engine.dispose()

    asyncio.run(go())
    return migrated_db_path


def _count(db: Path, table: str) -> int:
    conn = sqlite3.connect(db)
    try:
        return int(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
    finally:
        conn.close()


CLI_LINKS = GOOD.replace("10.99.3.1", "10.66.0.15")  # the CLI runs with the default tunnel subnet
TELEMT = telemt_text({"alice": SECRET_A, "bob": SECRET_B})


def _links_path(tmp_path: Path, text: str = CLI_LINKS) -> Path:
    path = tmp_path / "links.toml"
    path.write_text(text, encoding="utf-8")
    return path


def _invoke(args: list[str | Path], stdin: str | None = None) -> Any:
    return runner.invoke(importer_cmd.app, ["legacy", *map(str, args)], input=stdin)


def test_stdin_input_is_read_and_never_printed(
    migrated_db_path: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    db = _cli_db(migrated_db_path)
    links = _links_path(tmp_path)
    with caplog.at_level(logging.INFO):
        dry = _invoke(["--db", db, "--telemt-toml", "-", "--links-file", links, "--json"], TELEMT)
        assert dry.exit_code == 0, dry.output
        sync = _invoke(["--db", db, "--telemt-toml", "-", "--links-file", links, "--sync"], TELEMT)
        assert sync.exit_code == 0, sync.output
    assert "<stdin>" in sync.output
    assert json.loads(dry.stdout)["counts"]["create"] == 2
    assert _count(db, "users") >= 2  # the content was read
    assert _count(db, "entry_points") == 2
    leaks = (dry.stdout, dry.stderr, sync.stdout, sync.stderr, caplog.text)
    for text in leaks:
        for secret in (SECRET_A, SECRET_B, "00112233445566778899aabbccddeeff"):
            assert secret not in text.lower()
        assert "tg://" not in text
    assert_no_secrets(*leaks)


def test_stdin_can_carry_users_meta_instead(migrated_db_path: Path, tmp_path: Path) -> None:
    db = _cli_db(migrated_db_path)
    telemt = tmp_path / "telemt.toml"
    telemt.write_text(TELEMT, encoding="utf-8")
    meta = json.dumps({"users": {"alice": {"email": "alice@example.com"}}})
    result = _invoke(
        [
            "--db",
            db,
            "--telemt-toml",
            telemt,
            "--users-meta",
            "-",
            "--links-file",
            _links_path(tmp_path),
        ],
        meta,
    )
    assert result.exit_code == 0, result.output
    assert "users_meta.json" in result.output
    assert "<stdin>" in result.output


def test_two_stdin_options_are_refused(migrated_db_path: Path, tmp_path: Path) -> None:
    db = _cli_db(migrated_db_path)
    result = _invoke(["--db", db, "--telemt-toml", "-", "--users-meta", "-"], TELEMT)
    assert result.exit_code == 2
    assert "only one option may be '-'" in result.stderr
    assert "--telemt-toml" in result.stderr
    assert "--users-meta" in result.stderr
    assert SECRET_A not in result.output
    assert _count(db, "users") == 0


@pytest.mark.parametrize(
    ("stdin", "fragment"),
    [("", "standard input is empty"), ("  \n", "standard input is empty")],
)
def test_empty_stdin_is_refused(migrated_db_path: Path, stdin: str, fragment: str) -> None:
    db = _cli_db(migrated_db_path)
    result = _invoke(["--db", db, "--telemt-toml", "-"], stdin)
    assert result.exit_code == 2
    assert fragment in result.stderr


def test_invalid_stdin_is_refused_without_echoing_it(migrated_db_path: Path) -> None:
    db = _cli_db(migrated_db_path)
    broken = f'[access.users]\nalice = "{SECRET_A}\n'  # an unterminated string
    result = _invoke(["--db", db, "--telemt-toml", "-"], broken)
    assert result.exit_code == 2
    assert "<stdin>" in result.stderr
    assert "invalid TOML" in result.stderr
    assert SECRET_A not in result.output


def test_the_links_file_cannot_be_stdin(migrated_db_path: Path, tmp_path: Path) -> None:
    telemt = tmp_path / "telemt.toml"
    telemt.write_text(TELEMT, encoding="utf-8")
    result = _invoke(
        ["--db", _cli_db(migrated_db_path), "--telemt-toml", telemt, "--links-file", "-"]
    )
    assert result.exit_code == 2


def test_stdin_that_is_a_terminal_is_refused(
    migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Tty(io.StringIO):
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(sys, "stdin", Tty())
    from mtpanel.stdin_input import StdinError, read_stdin_text

    with pytest.raises(StdinError, match="terminal"):
        read_stdin_text(100)


def test_stdin_size_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    from mtpanel.stdin_input import StdinError, read_stdin_text

    class Fake:
        buffer = io.BytesIO(b"x" * 11)

        def isatty(self) -> bool:
            return False

    monkeypatch.setattr(sys, "stdin", Fake())
    with pytest.raises(StdinError, match="too large"):
        read_stdin_text(10)


def test_the_node_commands_read_stdin_too(monkeypatch: pytest.MonkeyPatch) -> None:
    class Fake:
        buffer = io.BytesIO(TELEMT.encode())

        def isatty(self) -> bool:
            return False

    monkeypatch.setattr(sys, "stdin", Fake())
    assert shadow_cmd.read_telemt_copy(Path("-")) == TELEMT


def test_option_combinations_are_checked(migrated_db_path: Path, tmp_path: Path) -> None:
    db = _cli_db(migrated_db_path)
    telemt = tmp_path / "telemt.toml"
    telemt.write_text(TELEMT, encoding="utf-8")
    links = _links_path(tmp_path)
    base: list[str | Path] = ["--db", db, "--telemt-toml", telemt]
    no_file = _invoke([*base, "--retire-missing-links"])
    assert (no_file.exit_code, "needs --links-file" in no_file.stderr) == (2, True)
    with_node = _invoke([*base, "--links-file", links, "--node-name", "n", "--node-ips", "8.8.8.8"])
    assert (with_node.exit_code, "cannot be combined" in with_node.stderr) == (2, True)
    sync_without_check = _invoke([*base, "--sync"])
    assert sync_without_check.exit_code == 2
    assert "--config or --links-file" in sync_without_check.stderr
    missing = _invoke([*base, "--links-file", tmp_path / "absent.toml"])
    assert missing.exit_code == 2
    assert _count(db, "users") == 0


def test_links_file_problems_are_all_reported_by_the_command(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    db = _cli_db(migrated_db_path)
    telemt = tmp_path / "telemt.toml"
    telemt.write_text(TELEMT, encoding="utf-8")
    bad = _links_path(tmp_path, DIRECT.replace("node-a", "ghost") + _bad(port="0", kind='"relay"'))
    result = _invoke(["--db", db, "--telemt-toml", telemt, "--links-file", bad])
    assert result.exit_code == 1
    for fragment in ("node 'ghost' does not exist", "'port' must be", "'kind' must be"):
        assert fragment in result.stdout
    sync = _invoke(["--db", db, "--telemt-toml", telemt, "--links-file", bad, "--sync"])
    assert sync.exit_code == 1
    assert "links file has problems" in sync.stderr
    assert _count(db, "users") == 0
    assert _count(db, "entry_points") == 0


def test_the_command_end_to_end_with_retire(migrated_db_path: Path, tmp_path: Path) -> None:
    db = _cli_db(migrated_db_path)
    telemt = tmp_path / "telemt.toml"
    telemt.write_text(TELEMT, encoding="utf-8")
    links = _links_path(tmp_path)
    base: list[str | Path] = ["--db", db, "--telemt-toml", telemt, "--links-file", links]
    assert _invoke([*base, "--sync"]).exit_code == 0
    assert _count(db, "entry_points") == 2
    again = _invoke([*base, "--apply", "--json"])
    assert again.exit_code == 0, again.output
    assert json.loads(again.stdout)["links_file"]["pending_changes"] == 0
    # drop the second link from the file: it stays (and is a difference) unless retired
    one = _links_path(tmp_path, DIRECT)
    base = ["--db", db, "--telemt-toml", telemt, "--links-file", one]
    refused = _invoke([*base, "--sync"])
    assert refused.exit_code == 1
    assert "sync refused" in refused.stderr
    retired = _invoke([*base, "--sync", "--retire-missing-links"])
    assert retired.exit_code == 0, retired.output
    assert "retire 1" in retired.stdout


async def test_apply_refuses_a_plan_with_problems(sessionmaker: Sm, tmp_path: Path) -> None:
    from mtpanel.importer.linksync import apply_link_sync, plan_link_sync
    from mtpanel.timeutil import FakeClock as Clock

    async with write_tx(sessionmaker) as session:
        plan = await plan_link_sync(session, parse_links_text(DIRECT), cfg())  # node-a is unknown
        with pytest.raises(ImportApplyError):
            await apply_link_sync(session, plan, cfg(), clock=Clock(NOW))
