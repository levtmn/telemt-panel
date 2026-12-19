"""``detect_drift``: a node changed behind the panel's back (design 5.5.1), by condition."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.models import AuditLog, NodeUserState
from mtpanel.domain.desired import (
    NULL_LIMITS,
    NULL_LIMITS_HASH,
    SYSTEM_LIMITS,
    Absent,
    Present,
    desired_hash,
    limits_hash,
)
from mtpanel.domain.sync_queue import DRIFT_SLACK_S, detect_drift
from tests.unit.test_sync_queue_support import (
    NOW,
    SECRET_A,
    SECRET_B,
    mk_node,
    mk_state,
    mk_user,
    state_of,
)

FP_A = secret_fingerprint(SECRET_A)
FP_B = secret_fingerprint(SECRET_B)
APPLIED_AT = NOW - 100


def applied_hash(
    *, enabled: bool = True, expiration: int | None = None, limits: Any = NULL_LIMITS
) -> str:
    return desired_hash(Present(SECRET_A, enabled, expiration, limits))


def converged(**overrides: Any) -> dict[str, Any]:
    """State columns of a pair that was applied at ``APPLIED_AT`` and observed since."""
    columns: dict[str, Any] = {
        "applied_rev": 2,
        "applied_hash": applied_hash(),
        "last_applied_at": APPLIED_AT,
        "obs_present": True,
        "obs_enabled": True,
        "obs_expires_at": None,
        "obs_secret_fp": FP_A,
        "obs_limits_hash": NULL_LIMITS_HASH,
        "obs_in_runtime": True,
        "obs_at": NOW,
    }
    columns.update(overrides)
    return columns


async def drift_audits(session: AsyncSession) -> list[AuditLog]:
    rows = await session.scalars(select(AuditLog).where(AuditLog.action == "node.drift"))
    return list(rows.all())


async def run(
    session: AsyncSession,
    state: dict[str, Any],
    *,
    node_columns: dict[str, Any] | None = None,
    user_columns: dict[str, Any] | None = None,
) -> tuple[int, NodeUserState]:
    node = await mk_node(session, **(node_columns or {}))
    user = await mk_user(session, rev=2, secret=SECRET_A, **(user_columns or {"status": "active"}))
    await mk_state(session, node, user, **state)
    report = await detect_drift(session, NOW)
    return report.total, await state_of(session, node, user)


# ---------------------------------------------------------------------------
# What is drift
# ---------------------------------------------------------------------------


async def test_a_converged_pair_is_not_drift(session: AsyncSession) -> None:
    total, row = await run(session, converged())
    assert total == 0
    assert row.applied_rev == 2


@pytest.mark.parametrize(
    "observed",
    [
        {"obs_enabled": False},  # someone disabled the user on the node
        {"obs_expires_at": NOW + 10_000},  # someone set an expiry
        {"obs_secret_fp": FP_B},  # the node holds another (known) secret
        {"obs_present": False, "obs_enabled": False},  # the user was removed from the node
        {"obs_limits_hash": limits_hash(SYSTEM_LIMITS)},  # limits appeared
    ],
)
async def test_a_node_side_change_is_drift(session: AsyncSession, observed: dict[str, Any]) -> None:
    total, row = await run(session, converged(**observed))
    assert total == 1
    assert (row.applied_rev, row.attempts, row.next_attempt_at) == (0, 0, None)


async def test_an_unknown_secret_fingerprint_cannot_be_drift(session: AsyncSession) -> None:
    total, row = await run(session, converged(obs_secret_fp=None))
    assert total == 0
    assert row.applied_rev == 2


async def test_a_runtime_lag_is_not_drift(session: AsyncSession) -> None:
    total, _ = await run(session, converged(obs_in_runtime=False))
    assert total == 0


# ---------------------------------------------------------------------------
# The time condition: obs_at > last_applied_at + 5
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("gap", "drift"),
    [(DRIFT_SLACK_S - 1, False), (DRIFT_SLACK_S, False), (DRIFT_SLACK_S + 1, True), (3600, True)],
)
async def test_the_observation_must_be_more_than_five_seconds_newer(
    session: AsyncSession, gap: int, drift: bool
) -> None:
    total, _ = await run(session, converged(obs_enabled=False, obs_at=APPLIED_AT + gap))
    assert (total == 1) is drift


async def test_an_observation_older_than_the_application_is_ignored(
    session: AsyncSession,
) -> None:
    total, _ = await run(session, converged(obs_enabled=False, obs_at=APPLIED_AT - 50))
    assert total == 0


@pytest.mark.parametrize(
    "columns",
    [
        {"obs_at": None},
        {"last_applied_at": None},
        {"obs_present": None},
        {"applied_hash": None},
        {"applied_rev": 0},
    ],
)
async def test_missing_inputs_skip_the_pair(session: AsyncSession, columns: dict[str, Any]) -> None:
    total, _ = await run(session, converged(obs_enabled=False, **columns))
    assert total == 0


async def test_a_pair_whose_rev_moved_on_is_not_checked(session: AsyncSession) -> None:
    # applied_rev != rev: the pair is dirty anyway and the reconciler will look at it
    total, row = await run(session, converged(applied_rev=1, obs_enabled=False))
    assert total == 0
    assert row.applied_rev == 1


# ---------------------------------------------------------------------------
# The expiry exception: the node-side expire-sweep is not drift
# ---------------------------------------------------------------------------


async def test_a_cut_by_the_nodes_expire_sweep_is_not_drift(session: AsyncSession) -> None:
    expired = NOW - 10
    state = converged(
        applied_hash=applied_hash(enabled=True, expiration=expired),
        obs_enabled=False,  # the sweep disabled the user at 23:59
        obs_expires_at=expired,
    )
    total, row = await run(session, state, user_columns={"status": "active", "expires_at": expired})
    assert total == 0
    assert row.applied_rev == 2


async def test_an_expired_but_still_enabled_user_is_not_drift_either(
    session: AsyncSession,
) -> None:
    expired = NOW - 10
    state = converged(
        applied_hash=applied_hash(enabled=True, expiration=expired),
        obs_enabled=True,
        obs_expires_at=expired,
    )
    total, _ = await run(session, state, user_columns={"status": "active", "expires_at": expired})
    assert total == 0  # hash(obs) equals applied_hash: the cut is the expiry loop's job


async def test_enabling_an_expired_user_on_the_node_is_drift_when_the_hash_changed(
    session: AsyncSession,
) -> None:
    expired = NOW - 10
    state = converged(
        applied_hash=applied_hash(enabled=False, expiration=expired),
        obs_enabled=True,  # someone re-enabled the cut user
        obs_expires_at=expired,
    )
    total, _ = await run(session, state, user_columns={"status": "active", "expires_at": expired})
    assert total == 1


# ---------------------------------------------------------------------------
# Other states of the user
# ---------------------------------------------------------------------------


async def test_a_disabled_user_that_someone_enabled_is_drift(session: AsyncSession) -> None:
    state = converged(applied_hash=applied_hash(enabled=False), obs_enabled=True)
    total, _ = await run(session, state, user_columns={"status": "disabled"})
    assert total == 1


async def test_a_deleted_user_that_reappears_is_drift(session: AsyncSession) -> None:
    gone = desired_hash(Absent())
    total, row = await run(
        session, converged(applied_hash=gone), user_columns={"status": "deleted"}
    )
    assert total == 1
    assert row.applied_rev == 0


async def test_a_deleted_user_that_stays_absent_is_not_drift(session: AsyncSession) -> None:
    gone = desired_hash(Absent())
    total, _ = await run(
        session,
        converged(applied_hash=gone, obs_present=False, obs_enabled=False),
        user_columns={"status": "deleted"},
    )
    assert total == 0


async def test_the_system_user_is_checked_against_its_own_limits(session: AsyncSession) -> None:
    system = converged(
        applied_hash=applied_hash(limits=SYSTEM_LIMITS),
        obs_limits_hash=limits_hash(SYSTEM_LIMITS),
    )
    total, _ = await run(session, system, user_columns={"status": "active", "is_system": True})
    assert total == 0


# ---------------------------------------------------------------------------
# Which nodes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("node_columns", "checked"),
    [
        ({}, True),
        ({"status": "error"}, True),
        ({"mode": "observe"}, False),
        ({"status": "paused"}, False),
        ({"status": "new"}, False),
        ({"status": "removed"}, False),
    ],
)
async def test_only_managed_pollable_nodes_are_checked(
    session: AsyncSession, node_columns: dict[str, Any], checked: bool
) -> None:
    total, _ = await run(session, converged(obs_enabled=False), node_columns=node_columns)
    assert (total == 1) is checked


async def test_the_node_filter_restricts_the_check(session: AsyncSession) -> None:
    a, b = await mk_node(session, "a"), await mk_node(session, "b")
    user = await mk_user(session, rev=2, secret=SECRET_A)
    for node in (a, b):
        await mk_state(session, node, user, **converged(obs_enabled=False))
    assert (await detect_drift(session, NOW, node_ids=[a.id])).by_node == {a.id: 1}
    assert (await state_of(session, b, user)).applied_rev == 2
    assert (await detect_drift(session, NOW, node_ids=[])).total == 0
    assert (await detect_drift(session, NOW)).by_node == {b.id: 1}


# ---------------------------------------------------------------------------
# The report and the audit
# ---------------------------------------------------------------------------


async def test_the_report_aggregates_per_node_and_writes_one_audit_row_per_node(
    session: AsyncSession,
) -> None:
    a, b = await mk_node(session, "a"), await mk_node(session, "b")
    users = [await mk_user(session, f"u{i}", rev=2, secret=SECRET_A) for i in range(3)]
    for node, count in ((a, 2), (b, 1)):
        for user in users[:count]:
            await mk_state(session, node, user, **converged(obs_enabled=False))
    report = await detect_drift(session, NOW)
    assert report.total == 3
    assert report.by_node == {a.id: 2, b.id: 1}
    assert report.samples[a.id] == ("u0", "u1")
    audit = (await session.scalars(select(AuditLog).where(AuditLog.action == "node.drift"))).all()
    assert sorted((row.entity_id, row.actor) for row in audit) == [
        (a.id, "worker"),
        (b.id, "worker"),
    ]
    assert all(row.entity_type == "node" for row in audit)
    assert all(SECRET_A not in (row.diff_json or "") for row in audit)


async def test_drift_is_found_once(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session, rev=2, secret=SECRET_A)
    await mk_state(session, node, user, **converged(obs_enabled=False))
    assert (await detect_drift(session, NOW)).total == 1
    assert (await detect_drift(session, NOW)).total == 0  # applied_rev is 0 now
    assert len(await drift_audits(session)) == 1


async def test_samples_are_capped(session: AsyncSession) -> None:
    node = await mk_node(session)
    for i in range(25):
        user = await mk_user(session, f"u{i:02d}", rev=2, secret=SECRET_A)
        await mk_state(session, node, user, **converged(obs_enabled=False))
    report = await detect_drift(session, NOW)
    assert report.total == 25
    assert len(report.samples[node.id]) == 20


async def test_no_drift_writes_nothing(session: AsyncSession) -> None:
    await run(session, converged())
    assert await drift_audits(session) == []
