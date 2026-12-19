# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""``node retire`` / ``node restore``: domain, migration 0009 and the command line (2026-12-18).

Retire is a panel-only transition to ``removed``; it frees the node's name and AWG address, and
restore brings it back as ``paused``.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from typer.testing import CliRunner

from mtpanel.cli_cmds import node as node_cmd
from mtpanel.db import maintenance, migrate
from mtpanel.db.engine import create_empty_database
from mtpanel.db.models import Job, Node, NodeUserState
from mtpanel.domain import entry_points as ep_domain
from mtpanel.domain import node_lifecycle as lc
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.errors import Conflict, NotFound
from mtpanel.domain.node_lifecycle import (
    RetireRefused,
    TransitionRefused,
    describe_transitions,
    restore_node,
    retire_node,
)
from mtpanel.timeutil import FakeClock
from mtpanel.worker.observe import POLLABLE_STATUSES
from tests.unit.test_domain_support import (
    ACTOR,
    audit_rows,
    make_clock,
    make_entry,
    make_node,
    make_plan,
    make_settings,
    make_user,
)
from tests.unit.test_node_cli import add, invoke, ok, rows, set_columns, status_of
from tests.unit.test_node_cli import clock as clock

NOW = make_clock().now()


async def set_node(session: AsyncSession, node_id: int, **columns: Any) -> None:
    sets = ", ".join(f"{name} = :{name}" for name in columns)
    await session.execute(
        text(f"UPDATE nodes SET {sets} WHERE id = :id"), {"id": node_id, **columns}
    )


async def db_node(session: AsyncSession, node_id: int) -> Node:
    return (
        await session.execute(
            select(Node).where(Node.id == node_id).execution_options(populate_existing=True)
        )
    ).scalar_one()


async def node_in(session: AsyncSession, status: str, **columns: Any) -> int:
    count = (await session.execute(select(func.count()).select_from(Node))).scalar_one()
    row = await make_node(session, name=f"node-{count}", awg_ip=f"10.66.0.{20 + count}")
    await set_node(session, row.id, status=status, **columns)
    return row.id


def job(node_id: int | None, status: str) -> Job:
    return Job(
        kind="node_probe",
        payload_json="{}",
        node_id=node_id,
        status=status,
        run_after=0,
        created_at=NOW,
        created_by="test",
    )


# --- retire: the status table -----------------------------------------------------------------


@pytest.mark.parametrize("status", ["new", "active", "error", "paused"])
async def test_retire_moves_a_live_node_to_removed(session: AsyncSession, status: str) -> None:
    node_id = await node_in(session, status)
    result = await retire_node(session, node_id, actor=ACTOR, clock=make_clock())
    assert result.changed and result.previous_status == status
    assert result.node.status == "removed"
    node = await db_node(session, node_id)
    assert node.status == "removed" and node.updated_at == NOW
    assert node.paused_at == NOW  # set when it was empty
    assert "removed" not in POLLABLE_STATUSES


async def test_retire_keeps_paused_at_and_sync_paused(session: AsyncSession) -> None:
    node_id = await node_in(session, "paused", paused_at=123, sync_paused=1)
    await retire_node(session, node_id, actor=ACTOR, clock=make_clock())
    node = await db_node(session, node_id)
    assert node.paused_at == 123 and node.sync_paused is True


async def test_retire_audit_row(session: AsyncSession) -> None:
    node_id = await node_in(session, "active")
    await retire_node(session, node_id, actor="cli", clock=make_clock())
    (row,) = await audit_rows(session, "node.retire")
    assert (row.actor, row.entity_type, row.entity_id) == ("cli", "node", node_id)
    assert json.loads(row.diff_json) == {"status": {"from": "active", "to": "removed"}}
    assert "выведена из эксплуатации" in row.summary
    assert "ничего не менялось" in row.summary


async def test_retire_of_a_removed_node_is_a_no_op(session: AsyncSession) -> None:
    node_id = await node_in(session, "removed", updated_at=5)
    result = await retire_node(session, node_id, actor=ACTOR, clock=make_clock())
    assert result.changed is False and result.previous_status == "removed"
    assert (await db_node(session, node_id)).updated_at == 5
    assert await audit_rows(session, "node.retire") == []


async def test_retire_refuses_a_provisioning_node(session: AsyncSession) -> None:
    node_id = await node_in(session, "provisioning")
    with pytest.raises(RetireRefused) as info:
        await retire_node(session, node_id, actor=ACTOR, clock=make_clock())
    assert isinstance(info.value, TransitionRefused)
    assert info.value.message and info.value.message_en
    assert (await db_node(session, node_id)).status == "provisioning"
    assert await audit_rows(session, "node.retire") == []


async def test_retire_unknown_node_is_not_found(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await retire_node(session, 999, actor=ACTOR, clock=make_clock())


async def test_retire_refuses_while_a_live_entry_point_exists_and_lists_it(
    session: AsyncSession,
) -> None:
    node = await make_node(session)
    entry = await make_entry(session, node.id, host="proxy.example.com", label="Основной")
    with pytest.raises(RetireRefused) as info:
        await retire_node(session, node.id, actor=ACTOR, clock=make_clock())
    for text_ in (info.value.message, info.value.message_en):
        assert f"id {entry.id}" in text_
        assert "Основной" in text_
        assert "proxy.example.com:443" in text_
    assert (await db_node(session, node.id)).status == "new"
    assert await audit_rows(session, "node.retire") == []


async def test_retire_after_retiring_the_entry_points(session: AsyncSession) -> None:
    node = await make_node(session)
    entry = await make_entry(session, node.id)
    await ep_domain.retire_entry_point(session, entry.id, actor=ACTOR, clock=make_clock())
    result = await retire_node(session, node.id, actor=ACTOR, clock=make_clock())
    assert result.changed and result.node.status == "removed"


async def test_retire_ignores_entry_points_of_other_nodes(session: AsyncSession) -> None:
    other = await make_node(session, name="other", awg_ip="10.66.0.12")
    await make_entry(session, other.id)
    node = await make_node(session)
    result = await retire_node(session, node.id, actor=ACTOR, clock=make_clock())
    assert result.changed


@pytest.mark.parametrize("job_status", ["queued", "running"])
async def test_retire_refuses_while_a_job_of_the_node_is_active(
    session: AsyncSession, job_status: str
) -> None:
    node = await make_node(session)
    session.add(job(node.id, job_status))
    await session.flush()
    with pytest.raises(RetireRefused) as info:
        await retire_node(session, node.id, actor=ACTOR, clock=make_clock())
    assert "задач" in info.value.message and "job" in info.value.message_en
    assert (await db_node(session, node.id)).status == "new"


@pytest.mark.parametrize("job_status", ["succeeded", "failed", "cancelled"])
async def test_retire_ignores_finished_jobs_and_jobs_of_other_nodes(
    session: AsyncSession, job_status: str
) -> None:
    node = await make_node(session)
    other = await make_node(session, name="other", awg_ip="10.66.0.12")
    session.add(job(node.id, job_status))
    session.add(job(other.id, "running"))
    session.add(job(None, "queued"))
    await session.flush()
    assert (await retire_node(session, node.id, actor=ACTOR, clock=make_clock())).changed


async def test_the_domain_never_commits(session: AsyncSession) -> None:
    node = await make_node(session)
    await retire_node(session, node.id, actor=ACTOR, clock=make_clock())
    await session.rollback()
    assert await session.scalar(select(func.count()).select_from(Node)) == 0


# --- what a retired node no longer takes part in -----------------------------------------------


async def test_a_retired_node_is_not_pollable_and_not_listed(session: AsyncSession) -> None:
    node_id = await node_in(session, "active")
    await retire_node(session, node_id, actor=ACTOR, clock=make_clock())
    status = (await db_node(session, node_id)).status
    assert status not in POLLABLE_STATUSES
    assert [n.id for n in await nodes_domain.list_nodes(session)] == []
    assert [n.id for n in await nodes_domain.list_nodes(session, include_removed=True)] == [node_id]


async def test_the_sync_queue_ignores_a_retired_node_and_keeps_its_history(
    session: AsyncSession,
) -> None:
    node = await make_node(session)
    plan = await make_plan(session)
    user = await make_user(session, plan)
    await nodes_domain.ensure_node_user_states(session)
    states = await session.scalar(select(func.count()).select_from(NodeUserState))
    assert states == 1
    await retire_node(session, node.id, actor=ACTOR, clock=make_clock())
    # history stays
    assert await session.scalar(select(func.count()).select_from(NodeUserState)) == 1
    # a second user gets no row for the retired node
    await make_user(session, plan, username="bob")
    assert await nodes_domain.ensure_node_user_states(session) == 0
    assert user.id and await session.scalar(select(func.count()).select_from(NodeUserState)) == 1

    from mtpanel.domain import sync_queue

    assert await sync_queue._eligible_nodes(session, NOW, ()) == {}


async def test_describe_transitions_offers_retire_and_restore(session: AsyncSession) -> None:
    for status in ("new", "active", "error", "paused"):
        t = describe_transitions(status)
        assert t.can_retire and not t.can_restore
    for status in ("provisioning", "removed"):
        assert not describe_transitions(status).can_retire
    assert describe_transitions("removed").can_restore
    assert not describe_transitions("paused").can_restore


def test_plan_transition_does_not_plan_retire() -> None:
    with pytest.raises(ValueError, match="retire"):
        lc.plan_transition("active", lc.LifecycleAction.RETIRE)


# --- name / AWG address reuse and restore -------------------------------------------------------


async def test_retire_frees_the_name_and_awg_address_and_restore_is_then_refused(
    session: AsyncSession,
) -> None:
    old = await make_node(session, name="node-a", awg_ip="10.66.0.30")
    await retire_node(session, old.id, actor=ACTOR, clock=make_clock())
    new = await make_node(session, name="node-a", awg_ip="10.66.0.30", public_ipv4="1.2.3.4")
    assert new.id != old.id and new.status == "new"
    # the name resolves to the live node, the retired one by its numeric id
    assert (await lc.resolve_node(session, "node-a")).id == new.id
    assert (await lc.resolve_node(session, str(old.id))).id == old.id
    with pytest.raises(RetireRefused) as info:
        await restore_node(session, old.id, actor=ACTOR, clock=make_clock())
    assert "node-a" in info.value.message_en
    assert (await db_node(session, old.id)).status == "removed"
    assert await audit_rows(session, "node.restore") == []


async def test_restore_refused_when_only_the_awg_address_clashes(session: AsyncSession) -> None:
    old = await make_node(session, name="old", awg_ip="10.66.0.30")
    await retire_node(session, old.id, actor=ACTOR, clock=make_clock())
    await make_node(session, name="other", awg_ip="10.66.0.30", public_ipv4="1.2.3.4")
    with pytest.raises(RetireRefused) as info:
        await restore_node(session, old.id, actor=ACTOR, clock=make_clock())
    assert "10.66.0.30" in info.value.message_en


async def test_restore_happy_path_gives_a_paused_node_and_an_audit_row(
    session: AsyncSession,
) -> None:
    node_id = await node_in(session, "active")
    await retire_node(session, node_id, actor=ACTOR, clock=make_clock())
    clock = FakeClock(NOW + 100)
    result = await restore_node(session, node_id, actor="cli", clock=clock)
    assert result.changed and result.node.status == "paused"
    node = await db_node(session, node_id)
    assert node.status == "paused" and node.updated_at == NOW + 100
    assert node.paused_at == NOW  # set by retire, kept
    (row,) = await audit_rows(session, "node.restore")
    assert json.loads(row.diff_json) == {"status": {"from": "removed", "to": "paused"}}
    assert row.entity_id == node_id and row.actor == "cli"
    # never straight to observing: the admin resumes it
    assert node.status not in POLLABLE_STATUSES
    resumed = await lc.resume_observing(session, node_id, actor=ACTOR, clock=make_clock())
    assert resumed.node.status == "active"


async def test_restore_does_not_resurrect_retired_entry_points(session: AsyncSession) -> None:
    node = await make_node(session)
    entry = await make_entry(session, node.id)
    await ep_domain.retire_entry_point(session, entry.id, actor=ACTOR, clock=make_clock())
    await retire_node(session, node.id, actor=ACTOR, clock=make_clock())
    await restore_node(session, node.id, actor=ACTOR, clock=make_clock())
    live = await session.scalar(
        text("SELECT count(*) FROM entry_points WHERE node_id = :n AND retired_at IS NULL"),
        {"n": node.id},
    )
    assert live == 0


@pytest.mark.parametrize("status", ["new", "active", "error", "paused", "provisioning"])
async def test_restore_refuses_a_node_that_is_not_retired(
    session: AsyncSession, status: str
) -> None:
    node_id = await node_in(session, status)
    with pytest.raises(RetireRefused) as info:
        await restore_node(session, node_id, actor=ACTOR, clock=make_clock())
    assert info.value.message == "Нода не выведена из эксплуатации"
    assert "not retired" in info.value.message_en
    assert await audit_rows(session, "node.restore") == []


async def test_restore_unknown_node_is_not_found(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await restore_node(session, 999, actor=ACTOR, clock=make_clock())


async def test_live_uniqueness_is_enforced_by_the_database_too(session: AsyncSession) -> None:
    a = await make_node(session, name="a", awg_ip="10.66.0.31")
    await retire_node(session, a.id, actor=ACTOR, clock=make_clock())
    b = await make_node(session, name="a", awg_ip="10.66.0.31", public_ipv4="1.2.3.4")
    with pytest.raises(Conflict):
        await make_node(session, name="a", awg_ip="10.66.0.32", public_ipv4="1.2.3.5")
    # updating a live node onto a retired node's name is fine, onto a live one is not
    renamed = await nodes_domain.update_node(
        session, b.id, actor=ACTOR, settings=make_settings(), clock=make_clock(), name="renamed"
    )
    assert renamed.name == "renamed"


# --- migration 0009 -----------------------------------------------------------------------------


def test_upgrade_0008_to_0009_keeps_the_rows_and_makes_uniqueness_live_only(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    create_empty_database(path)
    migrate.upgrade(path, "0008")
    conn = sqlite3.connect(path)
    ins = (
        "INSERT INTO nodes(name, status, public_ipv4, awg_ip, tls_domain, created_at, updated_at,"
        " api_port, notes) VALUES (?, ?, '8.8.8.8', ?, 'www.example.com', 1, 1, 9191, 'keep me')"
    )
    conn.execute(ins, ("node-a", "active", "10.66.0.11"))
    conn.execute(ins, ("gone", "removed", "10.66.0.12"))
    conn.execute(
        "INSERT INTO entry_points(node_id, kind, label, host, tls_domain, created_at, updated_at)"
        " VALUES (1, 'direct', 'E', 'h.example.com', 'www.example.com', 1, 1)"
    )
    with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
        conn.execute(ins, ("node-a", "new", "10.66.0.99"))  # old schema: unique over all rows
    conn.commit()
    conn.close()

    migrate.upgrade(path)
    migrate.assert_schema_at_head(path)
    assert migrate.current_revision(path) == "0009"
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("SELECT id, name, status, api_port, notes FROM nodes").fetchall() == [
            (1, "node-a", "active", 9191, "keep me"),
            (2, "gone", "removed", 9191, "keep me"),
        ]
        assert conn.execute("SELECT node_id FROM entry_points").fetchall() == [(1,)]
        sql = conn.execute("SELECT sql FROM sqlite_master WHERE name='nodes'").fetchone()[0]
        assert "uq_nodes" not in sql and "ck_nodes_status" in sql and "fk_nodes_ssh_key" in sql
        indexes = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        assert {"ux_nodes_name_live", "ux_nodes_awg_ip_live"} <= indexes
        # a live node cannot reuse a live name or address ...
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            conn.execute(ins, ("node-a", "new", "10.66.0.77"))
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            conn.execute(ins, ("fresh", "new", "10.66.0.11"))
        # ... but a retired node's are free
        conn.execute(ins, ("gone", "new", "10.66.0.12"))
        # a restore-like flip back to live is blocked by the index
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            conn.execute("UPDATE nodes SET status='paused' WHERE id=2")
        # the autoincrement ids still continue after the old maximum
        assert conn.execute("SELECT max(id) FROM nodes").fetchone() == (3,)
    finally:
        conn.close()
    assert maintenance.integrity_check(path) == []
    assert maintenance.foreign_key_check(path) == []


# --- command line -------------------------------------------------------------------------------


def test_retire_without_yes_changes_nothing_and_exits_2(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    code, out, err = invoke(migrated_db_path, "retire", "node-a")
    assert code == 2 and out == ""
    assert "panel only" in err and "--yes" in err
    assert status_of(migrated_db_path) == "new"
    assert rows(migrated_db_path, "SELECT count(*) FROM audit_log WHERE action='node.retire'") == [
        (0,)
    ]


def test_retire_with_yes_prints_the_line_and_audits(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    out = ok(migrated_db_path, "retire", "node-a", "--yes")
    assert out.strip() == "node-a: retired (panel only; telemt on the host was not touched)"
    assert status_of(migrated_db_path) == "removed"
    ((actor, action),) = rows(
        migrated_db_path, "SELECT actor, action FROM audit_log WHERE action='node.retire'"
    )
    assert (actor, action) == ("cli", "node.retire")
    # a second retire is a no-op: still exit 0, no second audit row
    again = ok(migrated_db_path, "retire", "node-a", "--yes")
    assert "already retired" in again
    assert rows(migrated_db_path, "SELECT count(*) FROM audit_log WHERE action='node.retire'") == [
        (1,)
    ]


def test_retire_unknown_node_exits_2(migrated_db_path: Path) -> None:
    code, _out, err = invoke(migrated_db_path, "retire", "ghost", "--yes")
    assert code == 2 and "no node matches 'ghost'" in err


def test_retire_refused_for_live_entry_points_exits_2_and_lists_them(
    migrated_db_path: Path,
) -> None:
    add(migrated_db_path)
    conn = sqlite3.connect(migrated_db_path)
    conn.execute(
        "INSERT INTO entry_points(node_id, kind, label, host, port, tls_domain, created_at,"
        " updated_at) VALUES (1, 'direct', 'Main', 'h.example.com', 443, 'www.example.com', 1, 1)"
    )
    conn.commit()
    conn.close()
    code, _out, err = invoke(migrated_db_path, "retire", "node-a", "--yes")
    assert code == 2
    assert "id 1" in err and "Main" in err and "h.example.com:443" in err
    assert status_of(migrated_db_path) == "new"


def test_retire_refused_for_a_running_job_and_for_provisioning(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    conn = sqlite3.connect(migrated_db_path)
    conn.execute(
        "INSERT INTO jobs(kind, payload_json, node_id, status, run_after, created_at, created_by)"
        " VALUES ('node_probe', '{}', 1, 'running', 0, 1, 't')"
    )
    conn.commit()
    conn.close()
    code, _out, err = invoke(migrated_db_path, "retire", "node-a", "--yes")
    assert code == 2 and "job" in err
    conn = sqlite3.connect(migrated_db_path)
    conn.execute("DELETE FROM jobs")
    conn.commit()
    conn.close()
    set_columns(migrated_db_path, "node-a", status="provisioning")
    code, _out, err = invoke(migrated_db_path, "retire", "node-a", "--yes")
    assert code == 2 and "provisioned" in err
    assert status_of(migrated_db_path) == "provisioning"


def test_list_hides_retired_nodes_and_list_all_shows_them(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    add(migrated_db_path, name="node-b", awg="10.66.0.12")
    ok(migrated_db_path, "retire", "node-a", "--yes")
    listed = ok(migrated_db_path, "list")
    assert "node-b" in listed and "node-a" not in listed
    everything = ok(migrated_db_path, "list", "--all")
    line = next(row for row in everything.splitlines() if "node-a" in row)
    assert "removed" in line and "node-b" in everything


def test_restore_by_id_and_name_prints_the_line(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    ok(migrated_db_path, "retire", "node-a", "--yes")
    out = ok(migrated_db_path, "restore", "1", "--yes")
    assert out.strip() == (
        "node-a: restored as paused; use 'mtpanel node resume' to observe it again"
    )
    assert status_of(migrated_db_path) == "paused"
    assert rows(migrated_db_path, "SELECT count(*) FROM audit_log WHERE action='node.restore'") == [
        (1,)
    ]
    ok(migrated_db_path, "retire", "node-a", "--yes")
    ok(migrated_db_path, "restore", "node-a", "--yes")  # the only row of that name: by name too
    assert status_of(migrated_db_path) == "paused"


def test_restore_without_yes_and_of_a_live_node_exit_2(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    code, _out, err = invoke(migrated_db_path, "restore", "node-a")
    assert code == 2 and "--yes" in err
    code, _out, err = invoke(migrated_db_path, "restore", "node-a", "--yes")
    assert code == 2 and "not retired" in err
    assert status_of(migrated_db_path) == "new"


def test_name_reuse_then_restore_of_the_old_node_is_refused(migrated_db_path: Path) -> None:
    add(migrated_db_path, name="node-a", awg="10.66.0.30")
    ok(migrated_db_path, "retire", "node-a", "--yes")
    add(migrated_db_path, name="node-a", awg="10.66.0.30")  # same name, same AWG address: fine
    code, _out, err = invoke(migrated_db_path, "restore", "1", "--yes")
    assert code == 2 and "live node" in err
    assert rows(migrated_db_path, "SELECT id, status FROM nodes ORDER BY id") == [
        (1, "removed"),
        (2, "new"),
    ]
    # the name addresses the live node; `show` reaches the retired one by id
    assert re.search(r"^id\s+2$", ok(migrated_db_path, "show", "node-a"), re.MULTILINE)
    assert "removed" in ok(migrated_db_path, "show", "1")


def test_the_new_commands_are_in_the_help() -> None:
    result = CliRunner().invoke(node_cmd.app, ["--help"])
    assert result.exit_code == 0 and "retire" in result.output and "restore" in result.output
    sub = CliRunner().invoke(node_cmd.app, ["restore", "--help"])
    assert "numeric id" in sub.output and "--yes" in sub.output
