"""Admin-ordered links and the "not for Russia" mark (T12): domain level.

Covers migration 0004 -> 0005, the one ordering helper every user-facing place goes through, the
global move (up/down across servers), ``set_entry_order``, the flag through create/update/audit
and the link objects handed to message templates.
"""

from __future__ import annotations

import importlib.util
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db import migrate
from mtpanel.db.engine import create_empty_database
from mtpanel.db.models import Node
from mtpanel.domain import entry_points as eps
from mtpanel.domain.errors import Conflict, NotFound, ValidationError
from mtpanel.links import build_links
from tests.unit.test_domain_support import (
    ACTOR,
    SECRET_A,
    audit_rows,
    make_clock,
    make_entry,
    make_node,
)

# --- migration 0004 -> 0005 ---------------------------------------------------------------------


def _database_at_0004(tmp_path: Path) -> Path:
    path = tmp_path / "old.db"
    create_empty_database(path)
    migrate.upgrade(path, "0004")
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO nodes(name, status, public_ipv4, awg_ip, tls_domain, created_at, updated_at)"
        " VALUES ('n', 'active', '8.8.8.8', '10.66.0.11', 'www.example.com', 1, 1)"
    )
    for index, (host, links) in enumerate((("a.example.com", 1), ("b.example.com", 0)), start=1):
        conn.execute(
            "INSERT INTO entry_points(node_id, kind, label, host, port, tls_domain, sort_order,"
            " in_links, created_at, updated_at) VALUES (1, 'direct', ?, ?, 443, 'www.example.com',"
            " ?, ?, 1, 1)",
            (f"L{index}", host, index * 10, links),
        )
    conn.commit()
    conn.close()
    assert migrate.current_revision(path) == "0004"
    return path


def test_migration_adds_the_flag_and_keeps_the_rows(tmp_path: Path) -> None:
    path = _database_at_0004(tmp_path)
    migrate.upgrade(path)
    assert migrate.current_revision(path) == migrate.head_revision()
    migrate.assert_schema_at_head(path)
    conn = sqlite3.connect(path)
    try:
        columns = {
            r[1]: (r[2], r[3], r[4]) for r in conn.execute("PRAGMA table_info(entry_points)")
        }
        assert columns["ru_blocked"] == ("INTEGER", 1, "0")  # NOT NULL, default 0
        assert list(columns)[-1] == "ru_blocked"
        assert conn.execute(
            "SELECT label, host, sort_order, in_links, ru_blocked FROM entry_points ORDER BY id"
        ).fetchall() == [("L1", "a.example.com", 10, 1, 0), ("L2", "b.example.com", 20, 0, 0)]
        conn.execute(
            "INSERT INTO entry_points(node_id, kind, label, host, port, tls_domain, created_at,"
            " updated_at, ru_blocked) VALUES (1, 'direct', 'M', 'c.example.com', 443,"
            " 'x.example.com', 1, 1, 1)"
        )
        assert conn.execute("SELECT ru_blocked FROM entry_points WHERE label='M'").fetchone() == (
            1,
        )
    finally:
        conn.close()


def test_the_migration_has_no_downgrade() -> None:
    path = migrate.MIGRATIONS_DIR / "versions" / "0005_entry_point_ru_blocked.py"
    spec = importlib.util.spec_from_file_location("migration_0005", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (module.revision, module.down_revision) == ("0005", "0004")
    with pytest.raises(NotImplementedError):
        module.downgrade()


# --- the ordering helper -------------------------------------------------------------------------


async def _world(session: AsyncSession) -> dict[str, int]:
    """Two servers; entry points: (label, node, sort_order, ru_blocked, in_links)."""
    a = (await make_node(session, name="node-a")).id
    b = (await make_node(session, name="node-b", public_ipv4="1.1.1.1", awg_ip="10.66.0.12")).id
    spec: list[tuple[str, int, int, bool, bool]] = [
        ("direct-a", a, 10, True, True),
        ("front-1", a, 20, False, True),
        ("direct-b", b, 30, True, True),
        ("front-2", b, 40, False, True),
        ("hidden", a, 5, False, False),
    ]
    ids: dict[str, int] = {}
    for label, node, order, blocked, shown in spec:
        entry = await make_entry(
            session,
            node,
            host=f"{label}.example.com",
            label=label,
            sort_order=order,
            ru_blocked=blocked,
            in_links=shown,
        )
        ids[label] = entry.id
    return ids


async def test_users_get_the_unmarked_links_first_then_the_marked_ones(
    session: AsyncSession,
) -> None:
    await _world(session)
    links = await eps.ordered_user_links(session, SECRET_A)
    assert [(link.label, link.ru_blocked) for link in links] == [
        ("front-1", False),
        ("front-2", False),
        ("direct-a", True),
        ("direct-b", True),
    ]
    assert [e.label for e in await eps.list_link_entry_points(session)] == [
        "front-1",
        "front-2",
        "direct-a",
        "direct-b",
    ]


async def test_preview_links_use_the_same_helper(session: AsyncSession) -> None:
    await _world(session)
    preview = await eps.preview_links(session)
    assert preview == await eps.ordered_user_links(session, eps.SAMPLE_SECRET)
    assert [link.ru_blocked for link in preview] == [False, False, True, True]


@pytest.mark.parametrize(
    ("rows", "expected"),
    [
        # (id, sort_order, ru_blocked)
        ([(1, 10, False), (2, 5, False)], [2, 1]),
        ([(1, 10, True), (2, 50, False)], [2, 1]),  # marked goes last whatever its sort_order
        ([(1, 10, False), (2, 10, False), (3, 10, False)], [1, 2, 3]),  # ties: by id
        ([(3, 10, True), (2, 10, True), (1, 20, False)], [1, 2, 3]),
        ([], []),
    ],
)
def test_user_facing_order_is_pure_and_total(
    rows: list[tuple[int, int, bool]], expected: list[int]
) -> None:
    class Row:
        def __init__(self, id: int, sort_order: int, ru_blocked: bool) -> None:
            self.id, self.sort_order, self.ru_blocked = id, sort_order, ru_blocked

    assert [r.id for r in eps.user_facing_order(Row(*r) for r in rows)] == expected


async def test_retired_hidden_and_removed_server_entries_are_left_out(
    session: AsyncSession,
) -> None:
    ids = await _world(session)
    await eps.retire_entry_point(session, ids["front-1"], actor=ACTOR)
    node_b = (await eps.get_entry_point(session, ids["front-2"])).node_id
    await session.execute(update(Node).where(Node.id == node_b).values(status="removed"))
    labels = [link.label for link in await eps.ordered_user_links(session, SECRET_A)]
    assert labels == ["direct-a"]  # hidden: in_links off; front-1 retired; node-b removed


async def test_an_invalid_secret_gives_no_links(session: AsyncSession) -> None:
    await _world(session)
    assert await eps.ordered_user_links(session, "not-a-secret") == []


async def test_link_objects_carry_the_mark_and_urls_do_not_change(session: AsyncSession) -> None:
    ids = await _world(session)
    marked = await eps.get_entry_point(session, ids["direct-a"])
    (plain,) = build_links(SECRET_A, [marked])
    assert plain.ru_blocked is True
    clone = [
        link for link in await eps.ordered_user_links(session, SECRET_A) if link.label == "direct-a"
    ]
    assert clone[0].url == plain.url  # the mark never touches the link itself


def test_template_links_keep_the_order_and_carry_ru_blocked() -> None:
    class Ep:
        def __init__(self, label: str, blocked: bool) -> None:
            self.label, self.host, self.port = label, f"{label}.example.com", 443
            self.tls_domain, self.ru_blocked = "www.example.com", blocked

    links = build_links(SECRET_A, [Ep("a", False), Ep("b", True)])
    items = eps.template_links(links)
    assert [i["label"] for i in items] == ["a", "b"]
    assert [i["ru_blocked"] for i in items] == [False, True]
    assert set(items[0]) == {"label", "url", "https_url", "ru_blocked"}
    assert items[0]["url"].startswith("tg://proxy?")
    assert items[0]["https_url"].startswith("https://")


async def test_the_user_page_and_the_bot_get_the_same_list_as_the_helper(
    session: AsyncSession,
) -> None:
    from mtpanel.domain import telegram_users as tg
    from mtpanel.domain import users as users_domain
    from tests.unit.test_domain_support import make_plan, make_user

    await _world(session)
    user = await make_user(session, await make_plan(session), "alice", secret=SECRET_A)
    expected = await eps.ordered_user_links(session, SECRET_A)
    assert [link.ru_blocked for link in expected] == [False, False, True, True]
    assert await users_domain.links_for_user(session, user) == expected
    assert await tg.user_links(session, user) == expected
    assert eps.template_links(expected)[2]["ru_blocked"] is True


# --- the flag: create, update, audit ------------------------------------------------------------


async def test_the_flag_defaults_to_false_and_is_audited_on_create_and_update(
    session: AsyncSession,
) -> None:
    node = (await make_node(session)).id
    entry = await make_entry(session, node)
    assert entry.ru_blocked is False
    (created,) = await audit_rows(session, "entry_point.create")
    assert json.loads(created.diff_json or "")["ru_blocked"] is False
    await eps.update_entry_point(session, entry.id, actor=ACTOR, ru_blocked=True)
    (updated,) = await audit_rows(session, "entry_point.update")
    assert json.loads(updated.diff_json or "") == {"ru_blocked": {"from": False, "to": True}}
    assert "ru_blocked" in updated.summary
    # setting the same value again is a no-op without an audit row
    await eps.update_entry_point(session, entry.id, actor=ACTOR, ru_blocked=True)
    assert len(await audit_rows(session, "entry_point.update")) == 1
    (row,) = await eps.list_entry_points(session)
    assert row.ru_blocked is True


@pytest.mark.parametrize("bad", ["yes", 1, 0, None, "1"])
async def test_the_flag_must_be_a_real_boolean(session: AsyncSession, bad: object) -> None:
    node = (await make_node(session)).id
    entry = await make_entry(session, node)
    with pytest.raises(ValidationError) as err:
        await eps.update_entry_point(session, entry.id, actor=ACTOR, ru_blocked=bad)
    assert err.value.field == "ru_blocked"


# --- global move --------------------------------------------------------------------------------


async def _user_labels(session: AsyncSession) -> list[str]:
    return [e.label for e in await eps.list_link_entry_points(session)]


@pytest.mark.parametrize(
    ("label", "direction", "moved", "expected"),
    [
        # user list: front-1, front-2, direct-a, direct-b
        ("front-1", "up", False, ["front-1", "front-2", "direct-a", "direct-b"]),  # edge
        ("front-1", "down", True, ["front-2", "front-1", "direct-a", "direct-b"]),  # across servers
        ("front-2", "up", True, ["front-2", "front-1", "direct-a", "direct-b"]),
        ("front-2", "down", False, ["front-1", "front-2", "direct-a", "direct-b"]),  # border
        ("direct-a", "up", False, ["front-1", "front-2", "direct-a", "direct-b"]),  # border
        ("direct-a", "down", True, ["front-1", "front-2", "direct-b", "direct-a"]),
        ("direct-b", "up", True, ["front-1", "front-2", "direct-b", "direct-a"]),
        ("direct-b", "down", False, ["front-1", "front-2", "direct-a", "direct-b"]),  # edge
    ],
)
async def test_global_move_swaps_neighbours_of_the_same_group_across_servers(
    session: AsyncSession, label: str, direction: str, moved: bool, expected: list[str]
) -> None:
    ids = await _world(session)
    result = await eps.move_entry_point(
        session,
        ids[label],
        direction=direction,  # type: ignore[arg-type]
        actor=ACTOR,
        scope="global",
    )
    assert result is moved
    assert await _user_labels(session) == expected
    audits = await audit_rows(session, "entry_point.reorder")
    assert len(audits) == (1 if moved else 0)


async def test_global_move_keeps_every_other_entry_in_place(session: AsyncSession) -> None:
    ids = await _world(session)
    before = {e.label: e.sort_order for e in await eps.list_entry_points(session)}
    await eps.move_entry_point(
        session, ids["front-1"], direction="down", actor=ACTOR, scope="global"
    )
    after = {e.label: e.sort_order for e in await eps.list_entry_points(session)}
    # front-1 and front-2 exchanged places; every other entry (also the hidden one) kept its place
    assert [k for k, _ in sorted(after.items(), key=lambda kv: kv[1])] == [
        "hidden",
        "direct-a",
        "front-2",
        "direct-b",
        "front-1",
    ]
    assert before != after


async def test_global_move_audit_names_the_actor_and_the_order(session: AsyncSession) -> None:
    ids = await _world(session)
    await eps.move_entry_point(
        session, ids["front-2"], direction="up", actor="admin:7", scope="global"
    )
    (row,) = await audit_rows(session, "entry_point.reorder")
    assert row.actor == "admin:7"
    assert json.loads(row.diff_json or "")["order"][:1] == [ids["hidden"]]


async def test_global_move_of_an_entry_that_users_do_not_see_is_refused(
    session: AsyncSession,
) -> None:
    ids = await _world(session)
    with pytest.raises(ValidationError):
        await eps.move_entry_point(
            session, ids["hidden"], direction="up", actor=ACTOR, scope="global"
        )
    assert await audit_rows(session, "entry_point.reorder") == []


async def test_server_scope_still_moves_inside_one_server(session: AsyncSession) -> None:
    ids = await _world(session)
    # node-a holds hidden(5), direct-a(10), front-1(20): front-1 moves above direct-a
    assert await eps.move_entry_point(session, ids["front-1"], direction="up", actor=ACTOR)
    rows = await eps.list_entry_points(session)
    assert [r.label for r in rows if r.node_name == "node-a"] == ["hidden", "front-1", "direct-a"]
    # at the edge of its server nothing happens, even though other servers' entries exist
    assert not await eps.move_entry_point(session, ids["front-2"], direction="down", actor=ACTOR)
    assert not await eps.move_entry_point(session, ids["direct-b"], direction="up", actor=ACTOR)


async def test_move_errors(session: AsyncSession) -> None:
    ids = await _world(session)
    with pytest.raises(NotFound):
        await eps.move_entry_point(session, 424242, direction="up", actor=ACTOR, scope="global")
    await eps.retire_entry_point(session, ids["front-1"], actor=ACTOR)
    with pytest.raises(Conflict):
        await eps.move_entry_point(session, ids["front-1"], direction="up", actor=ACTOR)
    with pytest.raises(ValidationError):
        await eps.move_entry_point(
            session,
            ids["front-2"],
            direction="sideways",  # type: ignore[arg-type]
            actor=ACTOR,
        )


# --- set_entry_order ---------------------------------------------------------------------------


async def test_set_entry_order_puts_the_listed_first_and_keeps_the_rest_in_order(
    session: AsyncSession,
) -> None:
    ids = await _world(session)
    # live order by sort_order: hidden(5) direct-a(10) front-1(20) direct-b(30) front-2(40)
    rows = await eps.set_entry_order(
        session, ids=[ids["front-2"], ids["direct-a"]], actor=ACTOR, clock=make_clock()
    )
    assert [r.label for r in rows] == ["front-2", "direct-a", "hidden", "front-1", "direct-b"]
    assert [r.sort_order for r in rows] == [10, 20, 30, 40, 50]
    (audit,) = await audit_rows(session, "entry_point.reorder")
    assert audit.actor == ACTOR


async def test_set_entry_order_with_everything_listed(session: AsyncSession) -> None:
    ids = await _world(session)
    order = [ids[k] for k in ("direct-b", "front-2", "front-1", "direct-a", "hidden")]
    rows = await eps.set_entry_order(session, ids=order, actor=ACTOR)
    assert [r.id for r in rows] == order


async def test_set_entry_order_the_same_order_writes_nothing(session: AsyncSession) -> None:
    ids = await _world(session)
    first = [ids["hidden"], ids["direct-a"]]
    await eps.set_entry_order(
        session, ids=first, actor=ACTOR
    )  # renumbers 5, 10, 20... to 10, 20...
    assert len(await audit_rows(session, "entry_point.reorder")) == 1
    await eps.set_entry_order(session, ids=first, actor=ACTOR)
    assert len(await audit_rows(session, "entry_point.reorder")) == 1  # nothing moved: no new row


@pytest.mark.parametrize("variant", ["unknown", "retired", "duplicate", "empty", "bool"])
async def test_set_entry_order_refuses_bad_lists_and_writes_nothing(
    session: AsyncSession, variant: str
) -> None:
    ids = await _world(session)
    await eps.retire_entry_point(session, ids["hidden"], actor=ACTOR)
    bad: dict[str, list[Any]] = {
        "unknown": [ids["front-1"], 424242],
        "retired": [ids["front-1"], ids["hidden"]],
        "duplicate": [ids["front-1"], ids["front-1"]],
        "empty": [],
        "bool": [True],
    }
    before = [(r.id, r.sort_order) for r in await eps.list_entry_points(session)]
    with pytest.raises(ValidationError) as err:
        await eps.set_entry_order(session, ids=bad[variant], actor=ACTOR)
    assert err.value.field == "ids"
    assert [(r.id, r.sort_order) for r in await eps.list_entry_points(session)] == before
    assert await audit_rows(session, "entry_point.reorder") == []
