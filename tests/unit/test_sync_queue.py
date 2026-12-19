"""``select_dirty``: the dirty query of design 5.2, row by row (tables, boundaries, ordering)."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import NodeUserState
from mtpanel.domain.sync_queue import (
    ERROR_NODE_RETRY_S,
    DirtyPair,
    ensure_state_rows,
    select_dirty,
)
from tests.unit.test_sync_queue_support import NOW, mk_node, mk_state, mk_user


async def dirty(session: AsyncSession, **kwargs: Any) -> list[tuple[int, int]]:
    kwargs.setdefault("global_paused", False)
    pairs = await select_dirty(session, NOW, **kwargs)
    return [(p.node_id, p.user_id) for p in pairs]


# ---------------------------------------------------------------------------
# applied_rev / next_attempt_at
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("applied", "rev", "selected"),
    [(0, 1, True), (1, 2, True), (4, 5, True), (5, 5, False), (6, 5, False), (0, 0, False)],
)
async def test_applied_rev_must_be_below_rev(
    session: AsyncSession, applied: int, rev: int, selected: bool
) -> None:
    node, user = await mk_node(session), await mk_user(session, rev=rev)
    await mk_state(session, node, user, applied_rev=applied)
    assert (await dirty(session) != []) is selected


@pytest.mark.parametrize(
    ("next_attempt_at", "selected"),
    [
        (None, True),
        (NOW - 1, True),
        (NOW, True),  # exactly due
        (NOW + 1, False),
        (NOW + 600, False),
    ],
)
async def test_next_attempt_at_gates_the_pair(
    session: AsyncSession, next_attempt_at: int | None, selected: bool
) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user, next_attempt_at=next_attempt_at)
    assert (await dirty(session) != []) is selected


# ---------------------------------------------------------------------------
# Node-level rules
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("columns", "selected"),
    [
        ({}, True),
        ({"mode": "observe"}, False),
        ({"status": "active"}, True),
        ({"status": "error"}, True),
        ({"status": "new"}, False),
        ({"status": "provisioning"}, False),
        ({"status": "paused"}, False),
        ({"status": "removed"}, False),
        ({"sync_paused": True}, False),
        ({"sync_paused": False}, True),
        ({"fast_fail_streak": 1}, False),  # the last fast poll was unsuccessful
        ({"fast_fail_streak": 7}, False),
        ({"fast_fail_streak": 0}, True),
    ],
)
async def test_node_level_rules(
    session: AsyncSession, columns: dict[str, Any], selected: bool
) -> None:
    mode = columns.pop("mode", "managed")
    status = columns.pop("status", "active")
    node = await mk_node(session, mode=mode, status=status, **columns)
    user = await mk_user(session)
    await mk_state(session, node, user)
    assert (await dirty(session) != []) is selected


async def test_global_pause_selects_nothing(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user)
    assert await dirty(session, global_paused=True) == []
    assert await dirty(session, global_paused=False) != []


@pytest.mark.parametrize(
    ("last_attempt_age", "selected"),
    [
        (None, True),  # never attempted
        (ERROR_NODE_RETRY_S - 1, False),  # 9 min 59 s ago: still waiting
        (ERROR_NODE_RETRY_S, True),  # exactly 10 minutes ago
        (ERROR_NODE_RETRY_S + 1, True),
        (0, False),
    ],
)
async def test_error_node_is_attempted_once_per_ten_minutes(
    session: AsyncSession, last_attempt_age: int | None, selected: bool
) -> None:
    node = await mk_node(session, status="error")
    user, other = await mk_user(session, "alice"), await mk_user(session, "bob")
    attempted = None if last_attempt_age is None else NOW - last_attempt_age
    await mk_state(session, node, user, last_attempt_at=attempted)
    await mk_state(session, node, other, last_attempt_at=None)  # the node's latest attempt counts
    assert (await dirty(session) != []) is selected


async def test_an_active_node_ignores_the_ten_minute_rule(session: AsyncSession) -> None:
    node, user = await mk_node(session, status="active"), await mk_user(session)
    await mk_state(session, node, user, last_attempt_at=NOW)
    assert await dirty(session) != []


async def test_exclude_nodes_removes_only_those_nodes(session: AsyncSession) -> None:
    held, free = await mk_node(session, "held"), await mk_node(session, "free")
    user = await mk_user(session)
    await mk_state(session, held, user)
    await mk_state(session, free, user)
    assert await dirty(session, exclude_nodes={held.id}) == [(free.id, user.id)]
    assert await dirty(session, exclude_nodes=()) == [(held.id, user.id), (free.id, user.id)]


# ---------------------------------------------------------------------------
# Maintenance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("user_columns", "selected"),
    [
        ({"status": "active", "expires_at": None}, False),  # an ordinary mutation waits
        ({"status": "active", "expires_at": NOW + 3600}, False),
        ({"status": "disabled"}, True),  # enabled=false goes through
        ({"status": "active", "expires_at": NOW}, True),  # expired exactly now: a cut
        ({"status": "active", "expires_at": NOW - 1}, True),
        ({"status": "active", "expires_at": NOW + 1}, False),
        ({"status": "deleted"}, False),  # a delete is not an enabled=false mutation
    ],
)
async def test_maintenance_lets_only_disabling_mutations_through(
    session: AsyncSession, user_columns: dict[str, Any], selected: bool
) -> None:
    node = await mk_node(session, maintenance_until=NOW + 60)
    user = await mk_user(session, **user_columns)
    await mk_state(session, node, user)
    assert (await dirty(session) != []) is selected


@pytest.mark.parametrize(
    ("until", "in_maintenance"), [(NOW + 1, True), (NOW, False), (NOW - 1, False)]
)
async def test_maintenance_ends_exactly_at_its_instant(
    session: AsyncSession, until: int, in_maintenance: bool
) -> None:
    node, user = await mk_node(session, maintenance_until=until), await mk_user(session)
    await mk_state(session, node, user)
    assert (await dirty(session) == []) is in_maintenance


async def test_maintenance_of_one_node_does_not_affect_the_others(session: AsyncSession) -> None:
    quiet = await mk_node(session, "quiet")
    busy = await mk_node(session, "busy", maintenance_until=NOW + 60)
    user = await mk_user(session)
    await mk_state(session, quiet, user)
    await mk_state(session, busy, user)
    assert await dirty(session) == [(quiet.id, user.id)]


# ---------------------------------------------------------------------------
# Ordering and limit
# ---------------------------------------------------------------------------


async def test_cuts_come_first_then_user_id(session: AsyncSession) -> None:
    node = await mk_node(session)
    normal_1 = await mk_user(session, "n1")
    expired = await mk_user(session, "expired", expires_at=NOW - 5)
    normal_2 = await mk_user(session, "n2")
    disabled = await mk_user(session, "disabled", status="disabled")
    deleted = await mk_user(session, "deleted", status="deleted")
    future = await mk_user(session, "future", expires_at=NOW + 5)
    for user in (normal_1, expired, normal_2, disabled, deleted, future):
        await mk_state(session, node, user)
    pairs = await select_dirty(session, NOW, global_paused=False)
    assert [p.user_id for p in pairs] == [
        expired.id,
        disabled.id,
        deleted.id,
        normal_1.id,
        normal_2.id,
        future.id,
    ]
    assert [p.cut for p in pairs] == [True, True, True, False, False, False]


async def test_pairs_of_one_user_are_adjacent_and_ordered_by_node(session: AsyncSession) -> None:
    first, second = await mk_node(session, "a"), await mk_node(session, "b")
    u1, u2 = await mk_user(session, "u1"), await mk_user(session, "u2")
    for user in (u2, u1):
        for node in (second, first):
            await mk_state(session, node, user)
    assert await dirty(session) == [
        (first.id, u1.id),
        (second.id, u1.id),
        (first.id, u2.id),
        (second.id, u2.id),
    ]


async def test_limit_bounds_the_result_and_keeps_the_cuts(session: AsyncSession) -> None:
    node = await mk_node(session)
    users = [await mk_user(session, f"n{i}") for i in range(5)]
    late_cut = await mk_user(session, "cut", expires_at=NOW - 1)
    for user in (*users, late_cut):
        await mk_state(session, node, user)
    pairs = await select_dirty(session, NOW, limit=3, global_paused=False)
    assert [p.user_id for p in pairs] == [late_cut.id, users[0].id, users[1].id]
    assert await select_dirty(session, NOW, limit=0, global_paused=False) == []


async def test_the_default_limit_is_two_hundred(session: AsyncSession) -> None:
    node = await mk_node(session)
    for i in range(205):
        await mk_state(session, node, await mk_user(session, f"u{i:03d}"))
    assert len(await select_dirty(session, NOW, global_paused=False)) == 200


async def test_the_result_carries_rev_and_cut_flag(session: AsyncSession) -> None:
    node = await mk_node(session)
    user = await mk_user(session, rev=7, expires_at=NOW)
    await mk_state(session, node, user)
    assert await select_dirty(session, NOW, global_paused=False) == [
        DirtyPair(node.id, user.id, 7, True)
    ]


async def test_system_users_are_selected_like_any_other(session: AsyncSession) -> None:
    node = await mk_node(session)
    probe = await mk_user(session, "_probe", is_system=True)
    await mk_state(session, node, probe)
    assert await dirty(session) == [(node.id, probe.id)]


async def test_no_managed_node_means_no_query_result(session: AsyncSession) -> None:
    node = await mk_node(session, mode="observe")
    await mk_state(session, node, await mk_user(session))
    assert await dirty(session) == []


# ---------------------------------------------------------------------------
# ensure_state_rows
# ---------------------------------------------------------------------------


async def test_ensure_state_rows_creates_missing_rows_for_managed_nodes(
    session: AsyncSession,
) -> None:
    managed = await mk_node(session, "m")
    await mk_node(session, "o", mode="observe")
    await mk_node(session, "r", status="removed")
    alive = await mk_user(session, "alive")
    await mk_user(session, "gone", status="deleted")
    existing = await mk_user(session, "existing")
    await mk_state(session, managed, existing, applied_rev=1)
    created = await ensure_state_rows(session)
    assert created == 1  # (managed, alive) only
    assert await ensure_state_rows(session) == 0  # idempotent
    assert await dirty(session) == [(managed.id, alive.id)]
    total = await session.scalar(select(func.count()).select_from(NodeUserState))
    assert total == 2  # nothing for the observe node, the removed node or the deleted user
