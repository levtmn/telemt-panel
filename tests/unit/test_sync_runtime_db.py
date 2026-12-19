"""``SyncRuntime`` against a database: tripping, admin requests, the clock guard, the facts."""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import AuditLog, Node, Setting
from mtpanel.domain import restore
from mtpanel.domain.errors import NotFound, ValidationError
from mtpanel.domain.sync_queue import GLOBAL_PAUSE_KEY, UserCounts, load_gate
from mtpanel.domain.sync_runtime import (
    ALLOW_KEY_PREFIX,
    ALLOW_SET_KEY_PREFIX,
    SKEW_MAX_AGE_S,
    GuardDecision,
    SyncRuntime,
    request_allow,
    request_allow_set,
    set_global_pause,
    sync_facts,
)
from tests.unit.test_sync_queue_support import NOW, mk_node

SMALL = UserCounts(total=100, active=100)
TRIP = GuardDecision(
    allowed=False, counted=True, kind="delete", reason="mass_delete", count=4, limit=3.0
)
TRIP_DISABLE = GuardDecision(
    allowed=False, counted=True, kind="disable", reason="mass_disable", count=21, limit=20.0
)


async def audit_actions(session: AsyncSession) -> list[str]:
    return list((await session.scalars(select(AuditLog.action).order_by(AuditLog.id))).all())


async def reload(session: AsyncSession, node: Node) -> Node:
    return (
        await session.execute(
            select(Node).where(Node.id == node.id).execution_options(populate_existing=True)
        )
    ).scalar_one()


async def setting(session: AsyncSession, key: str) -> Any:
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == key))
    return None if raw is None else json.loads(raw)


# ---------------------------------------------------------------------------
# trip
# ---------------------------------------------------------------------------


async def test_trip_pauses_the_node_with_the_reason_and_writes_the_audit(
    session: AsyncSession,
) -> None:
    node = await mk_node(session, "alpha")
    result = await SyncRuntime().trip(session, node.id, TRIP, now=NOW)
    assert (result.newly_paused, result.reason, result.global_paused) == (
        True,
        "mass_delete",
        False,
    )
    row = await reload(session, node)
    assert (row.sync_paused, row.sync_paused_reason) == (True, "mass_delete")
    audit = (await session.scalars(select(AuditLog))).all()
    assert [(a.action, a.actor, a.entity_type, a.entity_id) for a in audit] == [
        ("node.sync_paused", "worker", "node", node.id)
    ]
    assert "alpha" in (audit[0].summary or "")
    assert json.loads(audit[0].diff_json or "{}") == {
        "count": 4,
        "kind": "delete",
        "limit": 3.0,
        "reason": "mass_delete",
    }


async def test_trip_records_the_disable_reason(session: AsyncSession) -> None:
    node = await mk_node(session)
    await SyncRuntime().trip(session, node.id, TRIP_DISABLE, now=NOW)
    assert (await reload(session, node)).sync_paused_reason == "mass_disable"


async def test_tripping_a_paused_node_again_changes_nothing(session: AsyncSession) -> None:
    node = await mk_node(session)
    runtime = SyncRuntime()
    await runtime.trip(session, node.id, TRIP, now=NOW)
    again = await runtime.trip(session, node.id, TRIP_DISABLE, now=NOW + 5)
    assert again.newly_paused is False
    assert (await reload(session, node)).sync_paused_reason == "mass_delete"  # the first reason
    assert await audit_actions(session) == ["node.sync_paused"]


async def test_one_tripped_node_does_not_pause_the_fleet(session: AsyncSession) -> None:
    node = await mk_node(session)
    await mk_node(session, "other")
    result = await SyncRuntime().trip(session, node.id, TRIP, now=NOW)
    assert result.global_paused is False
    assert (await load_gate(session)).global_paused is False


async def test_two_tripped_nodes_set_the_global_pause(session: AsyncSession) -> None:
    a, b = await mk_node(session, "a"), await mk_node(session, "b")
    runtime = SyncRuntime()
    first = await runtime.trip(session, a.id, TRIP, now=NOW)
    second = await runtime.trip(session, b.id, TRIP_DISABLE, now=NOW + 1)
    assert (first.global_paused, second.global_paused) == (False, True)
    assert await setting(session, GLOBAL_PAUSE_KEY) is True
    assert (await load_gate(session)).blocked == "global_pause"
    assert await audit_actions(session) == [
        "node.sync_paused",
        "node.sync_paused",
        "sync.global_pause",
    ]
    pause = (
        await session.scalars(select(AuditLog).where(AuditLog.action == "sync.global_pause"))
    ).one()
    assert json.loads(pause.diff_json or "{}")["to"] is True


async def test_the_global_pause_is_set_once(session: AsyncSession) -> None:
    nodes = [await mk_node(session, f"n{i}") for i in range(3)]
    runtime = SyncRuntime()
    for node in nodes:
        await runtime.trip(session, node.id, TRIP, now=NOW)
    actions = await audit_actions(session)
    assert actions.count("sync.global_pause") == 1
    assert actions.count("node.sync_paused") == 3


async def test_a_node_paused_for_another_reason_does_not_count_towards_the_global_pause(
    session: AsyncSession,
) -> None:
    await mk_node(session, "manual", sync_paused=True, sync_paused_reason="maintenance")
    node = await mk_node(session, "tripped")
    result = await SyncRuntime().trip(session, node.id, TRIP, now=NOW)
    assert result.global_paused is False


async def test_a_custom_global_pause_threshold(session: AsyncSession) -> None:
    from mtpanel.domain.guard import MassChangeGuard

    node = await mk_node(session)
    runtime = SyncRuntime(MassChangeGuard(global_pause_nodes=1))
    assert (await runtime.trip(session, node.id, TRIP, now=NOW)).global_paused is True


# ---------------------------------------------------------------------------
# set_global_pause
# ---------------------------------------------------------------------------


async def test_global_pause_toggles_and_audits_the_key(session: AsyncSession) -> None:
    assert await set_global_pause(session, True, actor="admin:1", now=NOW, reason="test") is True
    assert await setting(session, GLOBAL_PAUSE_KEY) is True
    assert await set_global_pause(session, True, actor="admin:1", now=NOW) is False  # no change
    assert await set_global_pause(session, False, actor="admin:1", now=NOW + 5) is True
    assert await setting(session, GLOBAL_PAUSE_KEY) is False
    rows = (await session.scalars(select(AuditLog).order_by(AuditLog.id))).all()
    assert [json.loads(r.diff_json or "{}") for r in rows] == [
        {"from": False, "key": GLOBAL_PAUSE_KEY, "reason": "test", "to": True},
        {"from": True, "key": GLOBAL_PAUSE_KEY, "to": False},
    ]
    assert [r.actor for r in rows] == ["admin:1", "admin:1"]


# ---------------------------------------------------------------------------
# request_allow / request_allow_set / apply_requests
# ---------------------------------------------------------------------------


async def test_request_allow_leaves_a_request_and_an_audit_row(session: AsyncSession) -> None:
    node = await mk_node(session)
    await request_allow(session, node.id, actor="admin:1", now=NOW)
    assert await setting(session, f"{ALLOW_KEY_PREFIX}{node.id}") == {"at": NOW, "by": "admin:1"}
    audit = (await session.scalars(select(AuditLog))).one()
    assert (audit.action, audit.actor, audit.entity_id) == ("node.sync_allow", "admin:1", node.id)


async def test_request_allow_for_an_unknown_node_is_not_found(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await request_allow(session, 999, actor="admin:1", now=NOW)
    with pytest.raises(NotFound):
        await request_allow(session, -1, actor="admin:1", now=NOW)


async def test_applying_an_allow_request_grants_the_permission_and_resumes_the_node(
    session: AsyncSession,
) -> None:
    node = await mk_node(session, "alpha")
    runtime = SyncRuntime()
    await runtime.trip(session, node.id, TRIP, now=NOW)
    await request_allow(session, node.id, actor="admin:1", now=NOW + 60)
    report = await runtime.apply_requests(session, NOW + 61)
    assert (report.allowed_nodes, report.resumed_nodes, report.discarded) == (
        (node.id,),
        (node.id,),
        0,
    )
    row = await reload(session, node)
    assert (row.sync_paused, row.sync_paused_reason) == (False, None)
    assert runtime.guard.is_allowed(node.id, NOW + 61)
    assert runtime.precheck_delete(node.id, NOW + 61, 1, SMALL).counted is False
    assert await setting(session, f"{ALLOW_KEY_PREFIX}{node.id}") is None  # consumed
    assert "node.sync_resumed" in await audit_actions(session)


async def test_allow_does_not_lift_a_pause_that_the_guard_did_not_set(
    session: AsyncSession,
) -> None:
    node = await mk_node(session, sync_paused=True, sync_paused_reason="maintenance")
    runtime = SyncRuntime()
    await request_allow(session, node.id, actor="admin:1", now=NOW)
    report = await runtime.apply_requests(session, NOW)
    assert report.resumed_nodes == ()
    assert (await reload(session, node)).sync_paused is True


async def test_allow_does_not_clear_the_global_pause(session: AsyncSession) -> None:
    a, b = await mk_node(session, "a"), await mk_node(session, "b")
    runtime = SyncRuntime()
    await runtime.trip(session, a.id, TRIP, now=NOW)
    await runtime.trip(session, b.id, TRIP, now=NOW)
    await request_allow(session, a.id, actor="admin:1", now=NOW)
    await runtime.apply_requests(session, NOW)
    assert (await load_gate(session)).global_paused is True  # the administrator clears it


@pytest.mark.parametrize(
    ("age", "applied"), [(0, True), (1800, True), (1801, False), (7200, False)]
)
async def test_an_old_request_is_discarded(session: AsyncSession, age: int, applied: bool) -> None:
    node = await mk_node(session)
    runtime = SyncRuntime()
    await request_allow(session, node.id, actor="admin:1", now=NOW - age)
    report = await runtime.apply_requests(session, NOW)
    assert (report.allowed_nodes == (node.id,)) is applied
    assert report.discarded == (0 if applied else 1)
    assert await setting(session, f"{ALLOW_KEY_PREFIX}{node.id}") is None  # gone either way
    assert runtime.guard.is_allowed(node.id, NOW) is applied


async def test_malformed_requests_are_dropped(session: AsyncSession) -> None:
    node = await mk_node(session)
    for key, raw in [
        (f"{ALLOW_KEY_PREFIX}abc", '{"at": 1}'),
        (f"{ALLOW_KEY_PREFIX}{node.id}", "not json"),
        (f"{ALLOW_KEY_PREFIX}{node.id + 1}", '{"at": "yesterday"}'),
        (f"{ALLOW_SET_KEY_PREFIX}{node.id}", '{"at": 5, "users": ["x"]}'),
        (f"{ALLOW_SET_KEY_PREFIX}{node.id + 2}", "[1, 2]"),
    ]:
        session.add(Setting(key=key, value_json=raw, updated_at=NOW, updated_by="t"))
    await session.flush()
    report = await SyncRuntime().apply_requests(session, NOW)
    assert (report.allowed_nodes, report.granted_sets, report.discarded) == ((), (), 5)
    assert (
        await session.scalars(select(Setting.key).where(Setting.key.like("sync.allow%")))
    ).all() == []


async def test_no_requests_means_an_empty_report(session: AsyncSession) -> None:
    report = await SyncRuntime().apply_requests(session, NOW)
    assert (report.allowed_nodes, report.granted_sets, report.resumed_nodes, report.discarded) == (
        (),
        (),
        (),
        0,
    )


async def test_request_allow_set_defaults_to_the_managed_nodes(session: AsyncSession) -> None:
    managed = await mk_node(session, "m")
    observed = await mk_node(session, "o", mode="observe")
    count = await request_allow_set(session, [5, 6, 7], actor="admin:1", now=NOW)
    assert count == 1
    assert (await setting(session, f"{ALLOW_SET_KEY_PREFIX}{managed.id}"))["users"] == [5, 6, 7]
    assert await setting(session, f"{ALLOW_SET_KEY_PREFIX}{observed.id}") is None
    audit = (await session.scalars(select(AuditLog))).one()
    assert audit.action == "node.sync_allow_set"
    assert json.loads(audit.diff_json or "{}") == {"nodes": [managed.id], "users": 3}


async def test_request_allow_set_merges_requests_and_honours_the_node_list(
    session: AsyncSession,
) -> None:
    a, b = await mk_node(session, "a"), await mk_node(session, "b")
    await request_allow_set(session, [1, 2], actor="admin:1", now=NOW, node_ids=[a.id])
    await request_allow_set(session, [2, 3], actor="admin:1", now=NOW + 5, node_ids=[a.id, b.id])
    assert (await setting(session, f"{ALLOW_SET_KEY_PREFIX}{a.id}"))["users"] == [1, 2, 3]
    assert (await setting(session, f"{ALLOW_SET_KEY_PREFIX}{b.id}"))["users"] == [2, 3]


async def test_request_allow_set_validates_its_input(session: AsyncSession) -> None:
    with pytest.raises(ValidationError):
        await request_allow_set(session, [], actor="admin:1", now=NOW)
    with pytest.raises(ValidationError):
        await request_allow_set(session, [0, -4], actor="admin:1", now=NOW)
    import mtpanel.domain.sync_runtime as module

    old = module.MAX_ALLOW_SET_USERS
    module.MAX_ALLOW_SET_USERS = 2
    try:
        with pytest.raises(ValidationError):
            await request_allow_set(session, [1, 2, 3], actor="admin:1", now=NOW)
    finally:
        module.MAX_ALLOW_SET_USERS = old


async def test_applying_an_allow_set_request_grants_the_announced_users(
    session: AsyncSession,
) -> None:
    node = await mk_node(session)
    runtime = SyncRuntime()
    await request_allow_set(session, [11, 12], actor="admin:1", now=NOW, node_ids=[node.id])
    report = await runtime.apply_requests(session, NOW + 1)
    assert report.granted_sets == (node.id,)
    assert runtime.guard.granted_ids(node.id, NOW + 1) == frozenset({11, 12})
    assert await setting(session, f"{ALLOW_SET_KEY_PREFIX}{node.id}") is None


# ---------------------------------------------------------------------------
# Clock guard from the database
# ---------------------------------------------------------------------------


def polled(skew: float | None, age: int = 0) -> dict[str, Any]:
    return {"clock_skew_s": skew, "last_fast_poll_ok_at": NOW - age}


@pytest.mark.parametrize(
    ("nodes", "suspended"),
    [
        ([polled(-100.0)], True),
        ([polled(-60.0)], False),
        ([polled(-100.0), polled(-100.0), polled(0.0)], True),
        ([polled(-100.0), polled(0.0), polled(0.0)], False),
        ([polled(-100.0, age=SKEW_MAX_AGE_S)], True),  # exactly as old as allowed
        ([polled(-100.0, age=SKEW_MAX_AGE_S + 1)], False),  # stale: ignored
        ([polled(None)], False),
        ([{"clock_skew_s": -100.0, "last_fast_poll_ok_at": None}], False),
        ([{**polled(-100.0), "status": "paused"}], False),
        ([{**polled(-100.0), "status": "new"}], False),
        ([{**polled(-100.0), "status": "error"}], True),
        ([{**polled(-100.0), "mode": "observe"}], True),  # the clock is a fleet property
        ([], False),
    ],
)
async def test_clock_verdict_uses_the_fresh_skews_of_pollable_nodes(
    session: AsyncSession, nodes: list[dict[str, Any]], suspended: bool
) -> None:
    for index, columns in enumerate(nodes):
        extra = dict(columns)
        await mk_node(
            session,
            f"n{index}",
            status=extra.pop("status", "active"),
            mode=extra.pop("mode", "managed"),
            **extra,
        )
    verdict = await SyncRuntime().clock_verdict(session, NOW)
    assert verdict.suspended is suspended


async def test_clock_verdict_keeps_its_hysteresis_between_calls(session: AsyncSession) -> None:
    node = await mk_node(session, **polled(-100.0))
    runtime = SyncRuntime()
    assert (await runtime.clock_verdict(session, NOW)).suspended is True
    node.clock_skew_s = -45.0
    await session.flush()
    assert (await runtime.clock_verdict(session, NOW)).suspended is True
    node.clock_skew_s = -10.0
    await session.flush()
    assert (await runtime.clock_verdict(session, NOW)).suspended is False


# ---------------------------------------------------------------------------
# expiry gate and facts
# ---------------------------------------------------------------------------


async def test_the_expiry_gate_is_open_when_nothing_is_wrong(session: AsyncSession) -> None:
    await mk_node(session, **polled(0.0))
    gate = await SyncRuntime().expiry_gate(session, NOW)
    assert (gate.suspended, gate.reasons) == (False, ())
    assert await SyncRuntime().expiry_suspended(session, NOW) is False


async def test_the_expiry_gate_closes_for_each_reason(session: AsyncSession) -> None:
    node = await mk_node(session, **polled(-200.0))
    runtime = SyncRuntime()
    gate = await runtime.expiry_gate(session, NOW)
    assert (gate.suspended, gate.reasons) == (True, ("clock_guard",))
    assert gate.clock.ahead_s == 200.0
    node.clock_skew_s = 0.0
    await session.flush()
    await set_global_pause(session, True, actor="admin:1", now=NOW)
    assert (await runtime.expiry_gate(session, NOW)).reasons == ("global_pause",)
    await restore.enter_safe_mode(session, actor="cli", source="t", backup_taken_at=None, now=NOW)
    gate = await runtime.expiry_gate(session, NOW)
    assert gate.reasons == ("global_pause", "safe_mode")
    assert await runtime.expiry_suspended(session, NOW) is True


async def test_facts_describe_pauses_and_the_clock(session: AsyncSession) -> None:
    a = await mk_node(session, "a", **polled(-90.0))
    await mk_node(session, "manual", sync_paused=True, sync_paused_reason="maintenance")
    await mk_node(session, "gone", status="removed", sync_paused=True)
    runtime = SyncRuntime()
    await runtime.trip(session, a.id, TRIP, now=NOW)
    facts = await sync_facts(session, NOW, runtime)
    assert [(n.name, n.reason, n.by_guard) for n in facts.paused_nodes] == [
        ("a", "mass_delete", True),
        ("manual", "maintenance", False),
    ]
    assert [n.name for n in facts.mass_change_nodes] == ["a"]
    assert (facts.global_paused, facts.safe_mode) == (False, False)
    assert (facts.clock_suspended, facts.clock_ahead_s, facts.clock_nodes_used) == (True, 90.0, 1)
    assert facts.at == NOW
    assert (await runtime.facts(session, NOW)).paused_nodes == facts.paused_nodes


async def test_facts_without_a_runtime_use_a_fresh_clock_state(session: AsyncSession) -> None:
    await mk_node(session, **polled(-90.0))
    facts = await sync_facts(session, NOW)
    assert facts.clock_suspended is True
    assert facts.paused_nodes == ()
