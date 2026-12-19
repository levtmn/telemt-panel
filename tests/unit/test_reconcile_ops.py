# ruff: noqa: PT018, E501  (compound asserts keep the failing operand readable; divider lines)
"""Unknown users: requests, validation, the unknown list (design 5.5.2)."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import AuditLog, Setting
from mtpanel.domain import restore
from mtpanel.domain.errors import Conflict, NotFound, ValidationError
from mtpanel.domain.reconcile_ops import (
    COMMAND_PREFIX,
    list_commands,
    list_unknown,
    request_accept,
    request_accept_many,
    request_delete,
)
from mtpanel.domain.sync_queue import GLOBAL_PAUSE_KEY
from mtpanel.timeutil import FakeClock
from tests.unit.test_node_mode_support import (
    ACTOR,
    NOW,
    mk_node,
    mk_user,
    put_setting,
    put_summary,
)

CLOCK = FakeClock(NOW)

HOSTILE_NAMES = [
    "",
    " ",
    "a b",
    "../etc/passwd",
    "x" * 65,
    "name\nwith-newline",
    "ünïcode",
    "<script>alert(1)</script>",
    "a;b",
    "..",
    ".",
    "_probe",
    "‮evil",
]


async def audit_actions(session: AsyncSession) -> list[str]:
    return list(await session.scalars(select(AuditLog.action).order_by(AuditLog.id)))


@pytest.mark.parametrize("name", HOSTILE_NAMES)
async def test_hostile_names_are_refused_for_accept_and_delete(
    session: AsyncSession, name: str
) -> None:
    node = await mk_node(session, mode="managed")
    with pytest.raises(ValidationError):
        await request_accept(session, node.id, name, actor=ACTOR, clock=CLOCK)
    with pytest.raises(ValidationError):
        await request_delete(session, node.id, name, confirm=name, actor=ACTOR, clock=CLOCK)
    assert await list_commands(session) == []
    assert await audit_actions(session) == []


async def test_non_string_names_are_refused(session: AsyncSession) -> None:
    node = await mk_node(session)
    for bad in (None, 5, b"x", ["a"]):
        with pytest.raises(ValidationError):
            await request_accept(session, node.id, bad, actor=ACTOR, clock=CLOCK)  # type: ignore[arg-type]


async def test_accept_request_is_queued_audited_and_idempotent(session: AsyncSession) -> None:
    node = await mk_node(session)
    first = await request_accept(session, node.id, "stranger", actor=ACTOR, clock=CLOCK)
    again = await request_accept(
        session, node.id, "stranger", actor=ACTOR, clock=FakeClock(NOW + 5)
    )
    assert first == again
    assert (first.kind, first.state, first.username, first.at, first.by) == (
        "accept",
        "pending",
        "stranger",
        NOW,
        ACTOR,
    )
    assert await audit_actions(session) == ["node.unknown_accept_requested"]
    (stored,) = await list_commands(session, node.id)
    assert stored == first
    assert await list_commands(session, node.id + 1) == []


async def test_a_stale_pending_request_is_replaced(session: AsyncSession) -> None:
    node = await mk_node(session)
    await request_accept(session, node.id, "stranger", actor=ACTOR, clock=CLOCK)
    newer = await request_accept(
        session, node.id, "stranger", actor="admin:2", clock=FakeClock(NOW + 1801)
    )
    assert (newer.at, newer.by) == (NOW + 1801, "admin:2")
    assert len(await audit_actions(session)) == 2


async def test_accept_refuses_known_and_deleted_names(session: AsyncSession) -> None:
    node = await mk_node(session)
    await mk_user(session, "live")
    await mk_user(session, "gone", status="deleted")
    with pytest.raises(Conflict) as live:
        await request_accept(session, node.id, "live", actor=ACTOR, clock=CLOCK)
    assert live.value.field == "username"
    with pytest.raises(Conflict) as gone:
        await request_accept(session, node.id, "gone", actor=ACTOR, clock=CLOCK)
    assert "удал" in gone.value.message
    assert await list_commands(session) == []


async def test_accept_unknown_and_removed_nodes(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await request_accept(session, 42, "x", actor=ACTOR, clock=CLOCK)
    with pytest.raises(NotFound):
        await request_accept(session, 2**70, "x", actor=ACTOR, clock=CLOCK)
    removed = await mk_node(session, status="removed")
    with pytest.raises(Conflict):
        await request_accept(session, removed.id, "x", actor=ACTOR, clock=CLOCK)


async def test_bulk_accept_reports_each_refusal(session: AsyncSession) -> None:
    node = await mk_node(session)
    await mk_user(session, "known")
    queued, refused = await request_accept_many(
        session, node.id, ["a", "known", "a", "b c", "d"], actor=ACTOR, clock=CLOCK
    )
    assert [c.username for c in queued] == ["a", "d"]
    assert [name for name, _ in refused] == ["known", "b c"]
    with pytest.raises(ValidationError):
        await request_accept_many(
            session, node.id, [f"u{i}" for i in range(201)], actor=ACTOR, clock=CLOCK
        )


# --- delete ----------------------------------------------------------------------------------------


async def test_delete_needs_the_exact_confirmation(session: AsyncSession) -> None:
    node = await mk_node(session, mode="managed")
    for wrong in ("", "stranger ", "Stranger", "yes", "стрэнджер"):
        with pytest.raises(ValidationError) as info:
            await request_delete(
                session, node.id, "stranger", confirm=wrong, actor=ACTOR, clock=CLOCK
            )
        assert info.value.field == "confirm"
    assert await list_commands(session) == []
    ok = await request_delete(
        session, node.id, "stranger", confirm="stranger", actor=ACTOR, clock=CLOCK
    )
    assert (ok.kind, ok.state) == ("delete", "pending")
    assert await audit_actions(session) == ["node.unknown_delete_requested"]
    row = (
        await session.execute(
            select(AuditLog).where(AuditLog.action == "node.unknown_delete_requested")
        )
    ).scalar_one()
    assert json.loads(row.diff_json or "{}") == {"confirmed": True, "username": "stranger"}


@pytest.mark.parametrize(
    "node_kw",
    [
        {"mode": "observe"},
        {"mode": "managed", "status": "paused"},
        {"mode": "managed", "status": "error"},
        {"mode": "managed", "sync_paused": True, "sync_paused_reason": "mass_delete"},
    ],
)
async def test_delete_is_refused_where_nothing_may_be_mutated(
    session: AsyncSession, node_kw: dict[str, object]
) -> None:
    node = await mk_node(session, **node_kw)  # type: ignore[arg-type]
    with pytest.raises(Conflict):
        await request_delete(
            session, node.id, "stranger", confirm="stranger", actor=ACTOR, clock=CLOCK
        )
    assert await list_commands(session) == []


async def test_delete_is_refused_in_safe_mode_and_under_the_global_pause(
    session: AsyncSession,
) -> None:
    node = await mk_node(session, mode="managed")
    await restore.enter_safe_mode(session, actor="cli", source="t", backup_taken_at=None, now=NOW)
    with pytest.raises(Conflict):
        await request_delete(session, node.id, "s", confirm="s", actor=ACTOR, clock=CLOCK)
    await session.execute(Setting.__table__.delete())
    await put_setting(session, GLOBAL_PAUSE_KEY, True)
    with pytest.raises(Conflict):
        await request_delete(session, node.id, "s", confirm="s", actor=ACTOR, clock=CLOCK)


async def test_delete_of_a_live_panel_user_is_refused_but_a_tombstone_is_allowed(
    session: AsyncSession,
) -> None:
    node = await mk_node(session, mode="managed")
    await mk_user(session, "live")
    await mk_user(session, "gone", status="deleted")
    with pytest.raises(Conflict):
        await request_delete(session, node.id, "live", confirm="live", actor=ACTOR, clock=CLOCK)
    done = await request_delete(session, node.id, "gone", confirm="gone", actor=ACTOR, clock=CLOCK)
    assert done.username == "gone"


async def test_commands_of_different_kinds_and_nodes_are_separate(session: AsyncSession) -> None:
    a = await mk_node(session, "a", mode="managed")
    b = await mk_node(session, "b", mode="managed")
    await request_accept(session, a.id, "x", actor=ACTOR, clock=CLOCK)
    await request_delete(session, a.id, "x", confirm="x", actor=ACTOR, clock=CLOCK)
    await request_accept(session, b.id, "x", actor=ACTOR, clock=CLOCK)
    commands = await list_commands(session)
    assert sorted((c.node_id, c.kind) for c in commands) == sorted(
        [(a.id, "accept"), (a.id, "delete"), (b.id, "accept")]
    )
    keys = [c.key for c in commands]
    assert len(set(keys)) == 3 and all(k.startswith(COMMAND_PREFIX) for k in keys)


async def test_damaged_command_rows_are_ignored(session: AsyncSession) -> None:
    node = await mk_node(session)
    for suffix, value in (
        ("x.accept.1", {"state": "pending"}),
        (f"{node.id}.bogus.1", {"username": "a", "state": "pending", "at": 1}),
        (f"{node.id}.accept.2", {"username": "a", "state": "weird", "at": 1}),
        (f"{node.id}.accept.3", {"username": "a", "state": "pending", "at": True}),
        (f"{node.id}.accept", {"username": "a", "state": "pending", "at": 1}),
    ):
        await put_setting(session, COMMAND_PREFIX + suffix, value)
    await put_setting(session, f"{COMMAND_PREFIX}{node.id}.accept.4", [1, 2])
    assert await list_commands(session) == []


# --- the unknown list ---------------------------------------------------------------------------


async def test_list_unknown_without_a_summary(session: AsyncSession) -> None:
    node = await mk_node(session)
    listed = await list_unknown(session, node.id)
    assert (listed.observed_at, listed.entries, listed.unlisted) == (None, (), 0)


async def test_list_unknown_marks_reasons_commands_and_handled_names(session: AsyncSession) -> None:
    node = await mk_node(session, mode="managed")
    await put_summary(
        session, node, unknown=("fresh", "tomb", "accepted", "bad name", "_probe"), unknown_total=9
    )
    await mk_user(session, "tomb", status="deleted")
    await mk_user(session, "accepted")
    await request_accept(session, node.id, "fresh", actor=ACTOR, clock=CLOCK)
    listed = await list_unknown(session, node.id)
    by_name = {e.username: e for e in listed.entries}
    assert sorted(by_name) == ["_probe", "bad name", "fresh", "tomb"]  # "accepted" is handled
    assert by_name["fresh"].reason == "not_in_panel" and by_name["fresh"].acceptable
    assert by_name["fresh"].command is not None and by_name["fresh"].command.state == "pending"
    assert by_name["tomb"].reason == "deleted_in_panel"
    assert not by_name["bad name"].acceptable and not by_name["_probe"].acceptable
    assert listed.unlisted == 4
    assert listed.observed_at == NOW
