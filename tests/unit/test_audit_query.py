"""Unit tests of ``mtpanel.domain.audit_query`` (read-only audit queries, design 11.4)."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Node, User
from mtpanel.domain import audit, audit_query, nodes, plans, users
from mtpanel.domain.audit_query import AuditRow, linkable_entities, list_audit, recent_audit
from mtpanel.domain.errors import ValidationError
from mtpanel.timeutil import FakeClock
from tests.unit.test_web_harness import make_settings

T0 = 1_800_000_000
SOURCE = Path(audit_query.__file__)


async def add_rows(
    sm: async_sessionmaker[AsyncSession], rows: Sequence[dict[str, Any]]
) -> list[int]:
    """Insert audit rows through the real writer; ``at`` defaults to an increasing time."""
    ids: list[int] = []
    async with write_tx(sm) as s:
        for index, row in enumerate(rows):
            fields = {"actor": "admin:1", "action": "user.update", "now": T0 + index} | row
            ids.append((await audit.record(s, **fields)).id)
    return ids


@pytest.fixture
async def seeded(sessionmaker: async_sessionmaker[AsyncSession]) -> list[int]:
    return await add_rows(
        sessionmaker,
        [
            {"action": "user.create", "entity_type": "user", "entity_id": 1, "summary": "Создан"},
            {"action": "user.expiry", "entity_type": "user", "entity_id": 1, "summary": "Срок"},
            {"actor": "cli", "action": "plan.create", "entity_type": "plan", "entity_id": 7},
            {"actor": "worker", "action": "node.update", "entity_type": "node", "entity_id": 3},
            {"actor": "admin:2", "action": "auth.login", "entity_type": "admin", "entity_id": 2},
            {"action": "backup.create", "summary": "Резервная копия создана"},
        ],
    )


async def read(sm: async_sessionmaker[AsyncSession], **filters: Any) -> audit_query.Page[AuditRow]:
    async with read_session(sm) as s:
        return await list_audit(s, **filters)


# --- ordering, paging ------------------------------------------------------------------------


async def test_newest_first_with_total(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    page = await read(sessionmaker)
    assert page.total == 6
    assert [row.id for row in page.items] == list(reversed(seeded))
    assert page.limit == audit_query.DEFAULT_LIMIT
    assert page.offset == 0
    assert page.items[0].action == "backup.create"


async def test_equal_times_are_ordered_by_id_descending(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    ids = await add_rows(sessionmaker, [{"now": T0, "summary": f"row {i}"} for i in range(5)])
    page = await read(sessionmaker)
    assert [row.id for row in page.items] == sorted(ids, reverse=True)


async def test_pages_neither_repeat_nor_skip_rows(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    ids = await add_rows(sessionmaker, [{"now": T0 + i // 3} for i in range(23)])
    seen: list[int] = []
    for offset in range(0, 30, 5):
        page = await read(sessionmaker, limit=5, offset=offset)
        assert page.total == 23
        seen.extend(row.id for row in page.items)
    assert seen == sorted(ids, reverse=True)


async def test_offset_beyond_the_end_is_an_empty_page_with_the_total(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    page = await read(sessionmaker, offset=1000)
    assert page.items == []
    assert page.total == 6


async def test_empty_log(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    page = await read(sessionmaker)
    assert (page.items, page.total) == ([], 0)
    async with read_session(sessionmaker) as s:
        assert await recent_audit(s) == []


async def test_rows_carry_every_stored_field(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as s:
        await audit.record(
            s,
            actor="admin:9",
            action="user.update",
            entity_type="user",
            entity_id=4,
            summary="Изменён",
            diff={"display_name": {"from": "A", "to": "B"}},
            ip="203.0.113.5",
            request_id="req-1",
            now=T0,
        )
    (row,) = (await read(sessionmaker)).items
    assert (row.at, row.actor, row.ip, row.request_id) == (T0, "admin:9", "203.0.113.5", "req-1")
    assert (row.action, row.entity_type, row.entity_id) == ("user.update", "user", 4)
    assert row.summary == "Изменён"
    assert row.diff_json == '{"display_name":{"from":"A","to":"B"}}'


# --- filters ---------------------------------------------------------------------------------


async def test_actor_is_a_substring(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    assert {r.actor for r in (await read(sessionmaker, actor="admin")).items} == {
        "admin:1",
        "admin:2",
    }
    assert [r.actor for r in (await read(sessionmaker, actor="  ORK ")).items] == ["worker"]
    assert (await read(sessionmaker, actor="nobody")).total == 0


async def test_action_is_a_prefix(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    page = await read(sessionmaker, action="user")
    assert [r.action for r in page.items] == ["user.expiry", "user.create"]
    assert (await read(sessionmaker, action="user.cre")).total == 1
    assert (await read(sessionmaker, action="ser")).total == 0  # a prefix, not a substring


async def test_entity_type_and_id(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    assert (await read(sessionmaker, entity_type="user")).total == 2
    assert (await read(sessionmaker, entity_type="user", entity_id=1)).total == 2
    assert (await read(sessionmaker, entity_type="user", entity_id=2)).total == 0
    assert (await read(sessionmaker, entity_type="plan", entity_id=7)).total == 1
    assert (await read(sessionmaker, entity_type="USER")).total == 0  # exact


async def test_time_window_is_inclusive_since_and_exclusive_until(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    assert (await read(sessionmaker, since=T0 + 2)).total == 4
    assert (await read(sessionmaker, until=T0 + 2)).total == 2
    page = await read(sessionmaker, since=T0 + 1, until=T0 + 4)
    assert [r.action for r in page.items] == ["node.update", "plan.create", "user.expiry"]
    assert (await read(sessionmaker, since=T0 + 4, until=T0 + 4)).total == 0
    assert (await read(sessionmaker, since=T0 + 5, until=T0)).total == 0


async def test_text_search_folds_case_in_russian(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    assert [r.action for r in (await read(sessionmaker, text="РЕЗЕРВНАЯ")).items] == [
        "backup.create"
    ]
    assert (await read(sessionmaker, text="создан")).total == 2  # "Создан" and "создана"
    assert (await read(sessionmaker, text="срок")).total == 1
    assert (await read(sessionmaker, text="нет такого")).total == 0


async def test_rows_without_a_summary_never_match_a_text(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    page = await read(sessionmaker, text="e")
    assert all(row.summary is not None for row in page.items)


async def test_filters_combine_with_and(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    page = await read(
        sessionmaker, actor="admin:1", action="user", entity_type="user", entity_id=1, text="срок"
    )
    assert [r.action for r in page.items] == ["user.expiry"]
    assert (await read(sessionmaker, actor="cli", action="user")).total == 0


async def test_blank_filters_are_ignored(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    page = await read(sessionmaker, actor="  ", action="", entity_type=" ", text="\t ")
    assert page.total == 6


# --- LIKE escaping ---------------------------------------------------------------------------


async def test_like_wildcards_are_literal(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    await add_rows(
        sessionmaker,
        [
            {"actor": "my_bot", "action": "user_x", "summary": "100% готово"},
            {"actor": "myxbot", "action": "userAx", "summary": "100 готово"},
            {"actor": "cli", "action": "a.b", "summary": "путь C:\\tmp"},
        ],
    )
    assert [r.action for r in (await read(sessionmaker, action="user_")).items] == ["user_x"]
    assert (await read(sessionmaker, action="%")).total == 0
    assert [r.actor for r in (await read(sessionmaker, actor="my_")).items] == ["my_bot"]
    assert (await read(sessionmaker, actor="%")).total == 0
    assert [r.summary for r in (await read(sessionmaker, text="100%")).items] == ["100% готово"]
    assert (await read(sessionmaker, text="_")).total == 0
    assert (await read(sessionmaker, text="%")).total == 1
    assert (await read(sessionmaker, actor="cli\\")).total == 0
    assert (await read(sessionmaker, text="c:\\tmp")).total == 1
    assert (await read(sessionmaker, text="\\")).total == 1


async def test_sql_metacharacters_are_plain_text(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    for hostile in ("' OR 1=1 --", "x'; DROP TABLE audit_log; --", '" OR ""="', "%' --"):
        for name in ("actor", "action", "text"):
            assert (await read(sessionmaker, **{name: hostile})).total == 0
        assert (await read(sessionmaker, entity_type=hostile)).total == 0
    assert (await read(sessionmaker)).total == 6


# --- validation ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"limit": 0}, "limit"),
        ({"limit": -1}, "limit"),
        ({"limit": audit_query.MAX_LIMIT + 1}, "limit"),
        ({"limit": True}, "limit"),
        ({"limit": "10"}, "limit"),
        ({"offset": -1}, "offset"),
        ({"offset": audit_query.MAX_OFFSET + 1}, "offset"),
        ({"offset": False}, "offset"),
        ({"entity_id": 1}, "entity_id"),
        ({"entity_type": "user", "entity_id": 0}, "entity_id"),
        ({"entity_type": "user", "entity_id": -4}, "entity_id"),
        ({"entity_type": "user", "entity_id": 2**63}, "entity_id"),
        ({"entity_type": "user", "entity_id": True}, "entity_id"),
        ({"entity_type": "user", "entity_id": "1"}, "entity_id"),
        ({"since": -1}, "since"),
        ({"since": True}, "since"),
        ({"since": 2.5}, "since"),
        ({"until": 10**13}, "until"),
        ({"actor": "x" * (audit_query.MAX_TEXT_LEN + 1)}, "actor"),
        ({"action": "x" * 500}, "action"),
        ({"text": "я" * 201}, "text"),
        ({"entity_type": "x" * 201}, "entity_type"),
        ({"actor": 5}, "actor"),
        ({"text": b"bytes"}, "text"),
        ({"actor": "a\x00b"}, "actor"),
        ({"text": "line\nbreak"}, "text"),
        ({"action": "tab\there"}, "action"),
    ],
)
async def test_bad_values_are_validation_errors(
    sessionmaker: async_sessionmaker[AsyncSession], kwargs: dict[str, Any], field: str
) -> None:
    with pytest.raises(ValidationError) as caught:
        await read(sessionmaker, **kwargs)
    assert caught.value.field == field
    assert caught.value.message  # Russian text for the UI


async def test_the_largest_allowed_values_work(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    page = await read(
        sessionmaker,
        limit=audit_query.MAX_LIMIT,
        offset=audit_query.MAX_OFFSET,
        text="я" * audit_query.MAX_TEXT_LEN,
        until=253_402_300_799,
    )
    assert page.items == []


# --- strictly read-only ----------------------------------------------------------------------


async def test_queries_change_nothing_and_work_on_a_read_only_session(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    async with read_session(sessionmaker) as s:
        await list_audit(s, actor="admin", text="создан")
        await list_audit(s, entity_type="user", entity_id=1, limit=1)
        await recent_audit(s)
        await linkable_entities(s, [("user", 1), ("node", 2)])
    async with read_session(sessionmaker) as s:
        assert (await s.execute(select(func.count()).select_from(AuditLog))).scalar_one() == 6


def test_the_module_has_no_write_statements() -> None:
    """The module neither imports a write construct nor calls a session write method."""
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("sqlalchemy")
        for alias in node.names
    }
    assert imported.isdisjoint({"insert", "update", "delete", "text"})
    called = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert called.isdisjoint({"commit", "flush", "delete", "merge", "rollback", "add_all"})


# --- index use ---------------------------------------------------------------------------------


async def plan_of(session: AsyncSession, **filters: Any) -> str:
    """The ``EXPLAIN QUERY PLAN`` text of the page query for ``filters``."""
    captured: list[tuple[str, Any]] = []

    def capture(conn: Any, cursor: Any, statement: str, parameters: Any, *_: Any) -> None:
        captured.append((statement, parameters))

    sync_engine = session.bind.sync_engine  # type: ignore[union-attr]
    event.listen(sync_engine, "before_cursor_execute", capture)
    try:
        await list_audit(session, **filters)
    finally:
        event.remove(sync_engine, "before_cursor_execute", capture)
    statement, parameters = next(item for item in captured if "LIMIT" in item[0])
    connection = await session.connection()
    rows = (await connection.exec_driver_sql(f"EXPLAIN QUERY PLAN {statement}", parameters)).all()
    return "\n".join(str(row[-1]) for row in rows)


async def test_the_default_listing_walks_ix_audit_at_without_sorting(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    async with read_session(sessionmaker) as s:
        plan = await plan_of(s)
    assert "ix_audit_at" in plan
    assert "TEMP B-TREE" not in plan


async def test_a_time_window_searches_ix_audit_at(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    async with read_session(sessionmaker) as s:
        plan = await plan_of(s, since=T0, until=T0 + 100)
        with_text = await plan_of(s, since=T0, until=T0 + 100, actor="admin", text="создан")
    for text in (plan, with_text):
        assert "SEARCH" in text
        assert "ix_audit_at" in text
        assert "TEMP B-TREE" not in text


async def test_an_entity_filter_searches_ix_audit_entity(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    async with read_session(sessionmaker) as s:
        by_id = await plan_of(s, entity_type="user", entity_id=1)
        by_type = await plan_of(s, entity_type="user")
    for text in (by_id, by_type):
        assert "SEARCH" in text
        assert "ix_audit_entity" in text
    # type + id fixes the index prefix, so the rows already come out in ``at`` order; a type
    # alone leaves ``entity_id`` free and SQLite sorts the (index-selected) rows of that type
    assert "TEMP B-TREE" not in by_id


# --- recent_audit ----------------------------------------------------------------------------


async def test_recent_audit_is_the_newest_few(
    sessionmaker: async_sessionmaker[AsyncSession], seeded: list[int]
) -> None:
    async with read_session(sessionmaker) as s:
        rows = await recent_audit(s, limit=2)
        assert [r.id for r in rows] == [seeded[-1], seeded[-2]]
        assert len(await recent_audit(s)) == 5
        with pytest.raises(ValidationError):
            await recent_audit(s, limit=0)
        with pytest.raises(ValidationError):
            await recent_audit(s, limit=audit_query.MAX_LIMIT + 1)


# --- linkable_entities -----------------------------------------------------------------------


async def test_linkable_entities_only_names_objects_with_a_screen(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = FakeClock()
    async with write_tx(sessionmaker) as s:
        plan = await plans.create_plan(
            s,
            actor="cli",
            code="p1",
            name="План",
            kind="free",
            devices=None,
            period_unit=None,
            period_count=None,
            price_minor=0,
            clock=clock,
        )
        made = {}
        for name in ("live", "gone", "system"):
            made[name] = await users.create_user(
                s, actor="cli", username=name, display_name=name, plan_id=plan.id, clock=clock
            )
        await users.soft_delete_user(s, made["gone"].id, actor="cli", clock=clock)
        await s.execute(update(User).where(User.id == made["system"].id).values(is_system=True))
        node = await nodes.create_node(
            s,
            actor="cli",
            name="n1",
            public_ipv4="93.184.216.34",
            awg_ip="10.66.0.11",
            tls_domain="a.example.com",
            settings=make_settings(),
            clock=clock,
        )
        removed = await nodes.create_node(
            s,
            actor="cli",
            name="n2",
            public_ipv4="93.184.216.35",
            awg_ip="10.66.0.12",
            tls_domain="b.example.com",
            settings=make_settings(),
            clock=clock,
        )
        await s.execute(update(Node).where(Node.id == removed.id).values(status="removed"))
    async with read_session(sessionmaker) as s:
        found = await linkable_entities(
            s,
            [
                ("user", made["live"].id),
                ("user", made["gone"].id),
                ("user", made["system"].id),
                ("user", 99999),
                ("node", node.id),
                ("node", removed.id),
                ("node", 99999),
                ("plan", plan.id),
                ("admin", 1),
                (None, None),
                ("user", None),
                ("user", 0),
                ("user", -5),
                ("user", 2**63),
                ("node", node.id),
            ],
        )
        assert found == {("user", made["live"].id), ("node", node.id)}
        assert await linkable_entities(s, []) == set()
