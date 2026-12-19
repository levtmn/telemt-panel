"""Snapshots, gates, counts, recording of results and tombstones (``domain/sync_queue``)."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.models import Node, Setting
from mtpanel.domain import restore
from mtpanel.domain.desired import NULL_LIMITS_HASH, Absent, Present
from mtpanel.domain.diff import Observed
from mtpanel.domain.sync_queue import (
    GLOBAL_PAUSE_KEY,
    MAX_ERROR_CHARS,
    OBS_MAX_AGE_S,
    ObsUpdate,
    load_gate,
    load_snapshot,
    pending_tombstones,
    record_failure,
    record_success,
    release_node_retries,
    scrub_error,
    tombstone_cleared,
    user_counts,
)
from mtpanel.telemt.errors import (
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtNotFound,
    TelemtServerError,
    TelemtTransportError,
)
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
OBS = ObsUpdate(
    present=True,
    enabled=True,
    expires_at=NOW + 3600,
    secret_fp=FP_A,
    limits_hash=NULL_LIMITS_HASH,
    in_runtime=False,
    not_in_runtime_since=NOW,
)

# ---------------------------------------------------------------------------
# load_snapshot / cached_observed
# ---------------------------------------------------------------------------


async def test_snapshot_reads_user_node_and_state_in_one_go(session: AsyncSession) -> None:
    node = await mk_node(session, "alpha", status="error", maintenance_until=NOW + 5)
    user = await mk_user(session, "alice", rev=4, expires_at=NOW + 99, secret=SECRET_A)
    await mk_state(session, node, user, applied_rev=2, attempts=3, obs_present=True, obs_at=NOW)
    snap = await load_snapshot(session, node.id, user.id)
    assert snap is not None
    assert (snap.username, snap.rev, snap.status, snap.expires_at) == (
        "alice",
        4,
        "active",
        NOW + 99,
    )
    assert snap.secret == SECRET_A
    assert (snap.node_mode, snap.node_status, snap.node_sync_paused) == ("managed", "error", False)
    assert snap.maintenance_until == NOW + 5
    assert (snap.applied_rev, snap.attempts, snap.obs_present, snap.obs_at) == (2, 3, True, NOW)
    assert SECRET_A not in repr(snap)  # the secret is not printed


async def test_snapshot_is_none_for_a_missing_pair(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    assert await load_snapshot(session, node.id, user.id) is None  # no state row
    assert await load_snapshot(session, 999, 999) is None


async def test_snapshot_feeds_desired(session: AsyncSession) -> None:
    node = await mk_node(session)
    live = await mk_user(session, "live", expires_at=NOW + 10, secret=SECRET_A)
    gone = await mk_user(session, "gone", status="deleted", secret=SECRET_B)
    await mk_state(session, node, live)
    await mk_state(session, node, gone)
    snap_live = await load_snapshot(session, node.id, live.id)
    snap_gone = await load_snapshot(session, node.id, gone.id)
    assert snap_live is not None
    assert snap_gone is not None
    want = snap_live.desired(NOW)
    assert isinstance(want, Present)
    assert want.enabled is True
    assert want.expiration == NOW + 10
    assert isinstance(snap_live.desired(NOW + 10), Present)
    assert snap_live.desired(NOW + 10).enabled is False  # type: ignore[union-attr]
    assert isinstance(snap_gone.desired(NOW), Absent)


@pytest.mark.parametrize(
    ("age", "fresh"),
    [(0, True), (OBS_MAX_AGE_S - 1, True), (OBS_MAX_AGE_S, True), (OBS_MAX_AGE_S + 1, False)],
)
async def test_cached_observation_is_fresh_for_ten_minutes(
    session: AsyncSession, age: int, fresh: bool
) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(
        session,
        node,
        user,
        obs_present=True,
        obs_enabled=True,
        obs_limits_hash=NULL_LIMITS_HASH,
        obs_at=NOW - age,
    )
    snap = await load_snapshot(session, node.id, user.id)
    assert snap is not None
    assert (snap.cached_observed(NOW) is not None) is fresh


@pytest.mark.parametrize(
    "columns",
    [
        {},  # nothing observed yet
        {
            "obs_present": True,
            "obs_enabled": True,
            "obs_limits_hash": NULL_LIMITS_HASH,
        },  # no obs_at
        {"obs_at": NOW, "obs_enabled": True, "obs_limits_hash": NULL_LIMITS_HASH},  # no obs_present
        {"obs_present": True, "obs_at": NOW, "obs_limits_hash": NULL_LIMITS_HASH},  # no enabled
        {"obs_present": True, "obs_at": NOW, "obs_enabled": True},  # no limits hash
        {  # a hand-edited value the planner rejects is unknown, not an error
            "obs_present": True,
            "obs_at": NOW,
            "obs_enabled": True,
            "obs_limits_hash": "not-a-hash",
        },
        {
            "obs_present": True,
            "obs_at": NOW,
            "obs_enabled": True,
            "obs_limits_hash": NULL_LIMITS_HASH,
            "obs_secret_fp": "zz",
        },
    ],
)
async def test_incomplete_or_invalid_observations_are_unknown(
    session: AsyncSession, columns: dict[str, object]
) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user, **columns)
    snap = await load_snapshot(session, node.id, user.id)
    assert snap is not None
    assert snap.cached_observed(NOW) is None


async def test_cached_observation_values_round_trip(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(
        session,
        node,
        user,
        obs_present=True,
        obs_enabled=False,
        obs_expires_at=NOW + 7,
        obs_secret_fp=FP_A,
        obs_limits_hash=NULL_LIMITS_HASH,
        obs_in_runtime=False,
        obs_at=NOW,
    )
    snap = await load_snapshot(session, node.id, user.id)
    assert snap is not None
    assert snap.cached_observed(NOW) == Observed(
        present=True,
        enabled=False,
        expiration=NOW + 7,
        secret_fp=FP_A,
        limits_hash=NULL_LIMITS_HASH,
        in_runtime=False,
    )


async def test_cached_absence_is_the_absent_observation(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user, obs_present=False, obs_at=NOW)
    snap = await load_snapshot(session, node.id, user.id)
    assert snap is not None
    assert snap.cached_observed(NOW) == Observed.absent()


# ---------------------------------------------------------------------------
# Gate and counts
# ---------------------------------------------------------------------------


async def test_gate_reports_safe_mode_and_global_pause(session: AsyncSession) -> None:
    gate = await load_gate(session)
    assert (gate.safe_mode, gate.global_paused, gate.blocked) == (False, False, None)
    session.add(Setting(key=GLOBAL_PAUSE_KEY, value_json="true", updated_at=NOW, updated_by="t"))
    await session.flush()
    gate = await load_gate(session)
    assert (gate.global_paused, gate.blocked) == (True, "global_pause")
    await restore.enter_safe_mode(session, actor="cli", source="t", backup_taken_at=None, now=NOW)
    gate = await load_gate(session)
    assert (gate.safe_mode, gate.global_paused, gate.blocked) == (True, True, "safe_mode")


@pytest.mark.parametrize(
    ("raw", "paused"),
    [
        ("true", True),
        (" True ", True),
        ("false", False),
        ("null", False),
        ("1", True),
        ("", True),
        ("{broken", True),
        ("0", True),
    ],
)
async def test_global_pause_gate_fails_closed(
    session: AsyncSession, raw: str, paused: bool
) -> None:
    session.add(Setting(key=GLOBAL_PAUSE_KEY, value_json=raw, updated_at=NOW, updated_by="t"))
    await session.flush()
    assert (await load_gate(session)).global_paused is paused


async def test_user_counts_exclude_the_system_user_and_tombstones(session: AsyncSession) -> None:
    await mk_user(session, "a")
    await mk_user(session, "b")
    await mk_user(session, "c", status="disabled")
    await mk_user(session, "d", status="deleted")
    await mk_user(session, "_probe", is_system=True)
    counts = await user_counts(session)
    assert (counts.total, counts.active) == (3, 2)


async def test_user_counts_of_an_empty_panel(session: AsyncSession) -> None:
    counts = await user_counts(session)
    assert (counts.total, counts.active) == (0, 0)


# ---------------------------------------------------------------------------
# record_success
# ---------------------------------------------------------------------------


async def test_success_stores_the_applied_state_and_clears_the_errors(
    session: AsyncSession,
) -> None:
    node, user = await mk_node(session), await mk_user(session, rev=3)
    await mk_state(
        session,
        node,
        user,
        attempts=4,
        next_attempt_at=NOW + 500,
        last_error="boom",
        last_error_class="transport",
    )
    won = await record_success(
        session,
        node_id=node.id,
        user_id=user.id,
        rev0=3,
        applied_hash="h" * 64,
        now=NOW,
        obs=OBS,
        revision="rev-1",
    )
    assert won is True
    row = await state_of(session, node, user)
    assert (row.applied_rev, row.applied_hash) == (3, "h" * 64)
    assert (row.attempts, row.next_attempt_at, row.last_error, row.last_error_class) == (
        0,
        None,
        None,
        None,
    )
    assert (row.last_applied_at, row.last_attempt_at) == (NOW, NOW)
    assert (row.obs_present, row.obs_enabled, row.obs_expires_at) == (True, True, NOW + 3600)
    assert (row.obs_secret_fp, row.obs_limits_hash) == (FP_A, NULL_LIMITS_HASH)
    assert (row.obs_in_runtime, row.obs_at, row.not_in_runtime_since) == (False, NOW, NOW)
    assert (await session.get(Node, node.id, populate_existing=True)).last_own_revision == "rev-1"  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("applied", "rev0", "wins"),
    [(0, 1, True), (1, 2, True), (2, 2, False), (3, 2, False), (5, 2, False)],
)
async def test_success_is_a_compare_and_set_on_applied_rev(
    session: AsyncSession, applied: int, rev0: int, wins: bool
) -> None:
    node, user = await mk_node(session), await mk_user(session, rev=9)
    await mk_state(session, node, user, applied_rev=applied, last_error="keep")
    won = await record_success(
        session, node_id=node.id, user_id=user.id, rev0=rev0, applied_hash="h", now=NOW, obs=OBS
    )
    assert won is wins
    row = await state_of(session, node, user)
    assert row.applied_rev == (rev0 if wins else applied)
    assert (row.last_error == "keep") is (not wins)  # a lost CAS changes nothing
    assert (row.obs_present is None) is (not wins)


async def test_success_without_observation_keeps_the_cached_one(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user, obs_present=True, obs_enabled=True, obs_at=NOW - 5)
    await record_success(
        session, node_id=node.id, user_id=user.id, rev0=1, applied_hash="h", now=NOW
    )
    row = await state_of(session, node, user)
    assert (row.obs_present, row.obs_enabled, row.obs_at) == (True, True, NOW - 5)
    assert row.applied_rev == 1


async def test_a_lost_cas_still_remembers_the_nodes_own_revision(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user, applied_rev=1)
    won = await record_success(
        session,
        node_id=node.id,
        user_id=user.id,
        rev0=1,
        applied_hash="h",
        now=NOW,
        revision="r-9",
    )
    assert won is False
    assert (await session.get(Node, node.id, populate_existing=True)).last_own_revision == "r-9"  # type: ignore[union-attr]


async def test_success_without_a_revision_leaves_last_own_revision(session: AsyncSession) -> None:
    node = await mk_node(session, last_own_revision="keep")
    user = await mk_user(session)
    await mk_state(session, node, user)
    await record_success(
        session, node_id=node.id, user_id=user.id, rev0=1, applied_hash="h", now=NOW
    )
    assert (await session.get(Node, node.id, populate_existing=True)).last_own_revision == "keep"  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# record_failure
# ---------------------------------------------------------------------------


def rand_half() -> float:
    return 0.5


@pytest.mark.parametrize(
    ("error", "attempts_before", "delay"),
    [
        (TelemtTransportError("x", endpoint="e"), 0, 5),
        (TelemtTransportError("x", endpoint="e"), 1, 10),
        (TelemtTransportError("x", endpoint="e"), 4, 80),
        (TelemtTransportError("x", endpoint="e"), 9, 600),  # capped
        (TelemtTransportError("x", endpoint="e"), 50, 600),
        (TelemtServerError("x", status=500, endpoint="e"), 0, 5),
        (TelemtAuthError("x", status=401, endpoint="e"), 0, 600),
        (TelemtBadRequest("x", status=400, endpoint="e"), 3, 600),
        # conflicts: three immediate retries, then backoff restarting at the first step
        (TelemtConflict("x", status=409, code="revision_conflict", endpoint="e"), 0, 0),
        (TelemtConflict("x", status=409, code="revision_conflict", endpoint="e"), 2, 0),
        (TelemtConflict("x", status=409, code="revision_conflict", endpoint="e"), 3, 5),
        (TelemtConflict("x", status=409, code="config_patch_not_atomic", endpoint="e"), 4, 10),
        # answers that must not be retried hot wait ten minutes
        (TelemtConflict("x", status=409, code="last_user_forbidden", endpoint="e"), 0, 600),
        (TelemtConflict("x", status=409, code="user_exists", endpoint="e"), 0, 600),
        (TelemtNotFound("x", status=404, code="not_found", endpoint="e", route=True), 0, 600),
    ],
)
async def test_failure_schedules_the_retry_with_the_error_tables_delay(
    session: AsyncSession, error: Exception, attempts_before: int, delay: int
) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user, attempts=attempts_before)
    record = await record_failure(
        session,
        node_id=node.id,
        user_id=user.id,
        now=NOW,
        error_class="x",
        message="m",
        error=error,  # type: ignore[arg-type]
        rand=rand_half,
    )
    assert record.attempts == attempts_before + 1
    assert record.next_attempt_at == NOW + delay
    row = await state_of(session, node, user)
    assert (row.attempts, row.next_attempt_at, row.last_attempt_at) == (
        attempts_before + 1,
        NOW + delay,
        NOW,
    )


async def test_failure_without_an_error_uses_the_plain_backoff(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user, attempts=2)
    record = await record_failure(
        session,
        node_id=node.id,
        user_id=user.id,
        now=NOW,
        error_class="not_converged",
        message="m",
        rand=rand_half,
    )
    assert record.next_attempt_at == NOW + 20


async def test_an_explicit_delay_wins_and_is_rounded_up(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user)
    record = await record_failure(
        session,
        node_id=node.id,
        user_id=user.id,
        now=NOW,
        error_class="x",
        message="m",
        error=TelemtTransportError("x", endpoint="e"),
        retry_in_s=12.2,
    )
    assert record.next_attempt_at == NOW + 13


async def test_a_negative_delay_never_schedules_in_the_past(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user)
    record = await record_failure(
        session, node_id=node.id, user_id=user.id, now=NOW, error_class="x", message="m",
        retry_in_s=-5.0,
    )  # fmt: skip
    assert record.next_attempt_at == NOW


async def test_failure_stores_a_scrubbed_bounded_message_and_class(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user)
    leak = (
        f"HTTP 500 secret={SECRET_A} ee{SECRET_B}74657374 Authorization: Bearer abc.def "
        + "x" * 400
    )
    await record_failure(
        session,
        node_id=node.id,
        user_id=user.id,
        now=NOW,
        error_class="a_very_long_error_class_name_that_overflows",
        message=leak,
        retry_in_s=1,
    )
    row = await state_of(session, node, user)
    assert row.last_error is not None
    assert SECRET_A not in row.last_error
    assert SECRET_B not in row.last_error
    assert "abc.def" not in row.last_error
    assert len(row.last_error) <= MAX_ERROR_CHARS
    assert row.last_error_class == "a_very_long_error_class_name_that_overflows"[:32]


async def test_failure_can_refresh_the_observation(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session)
    await mk_state(session, node, user, obs_present=False)
    await record_failure(
        session,
        node_id=node.id,
        user_id=user.id,
        now=NOW,
        error_class="not_converged",
        message="m",
        retry_in_s=60,
        obs=OBS,
        revision="r-2",
    )
    row = await state_of(session, node, user)
    assert (row.obs_present, row.obs_at, row.applied_rev) == (True, NOW, 0)
    assert (await session.get(Node, node.id, populate_existing=True)).last_own_revision == "r-2"  # type: ignore[union-attr]


async def test_failure_keeps_applied_rev_and_hash(session: AsyncSession) -> None:
    node, user = await mk_node(session), await mk_user(session, rev=3)
    await mk_state(session, node, user, applied_rev=2, applied_hash="old")
    await record_failure(
        session, node_id=node.id, user_id=user.id, now=NOW, error_class="x", message="m",
        retry_in_s=1,
    )  # fmt: skip
    row = await state_of(session, node, user)
    assert (row.applied_rev, row.applied_hash) == (2, "old")


@pytest.mark.parametrize(
    ("text", "forbidden"),
    [
        (f"x {SECRET_A} y", SECRET_A),
        (f"link tg://proxy?server=h&port=443&secret=ee{SECRET_A}74657374", SECRET_A),
        ("Authorization: Bearer topsecrettoken", "topsecrettoken"),
        ("line1\nline2\r\nline3", "\n"),
    ],
)
def test_scrub_error_removes_secrets_and_newlines(text: str, forbidden: str) -> None:
    assert forbidden not in scrub_error(text)


def test_scrub_error_cuts_to_the_limit() -> None:
    cut = scrub_error("word " * 200)
    assert len(cut) == MAX_ERROR_CHARS
    assert cut.endswith("…")
    assert scrub_error("short") == "short"
    assert scrub_error("w" * MAX_ERROR_CHARS) == "w" * MAX_ERROR_CHARS  # exactly at the limit


# ---------------------------------------------------------------------------
# release_node_retries
# ---------------------------------------------------------------------------


async def test_release_clears_only_node_level_waits_of_that_node(session: AsyncSession) -> None:
    node, other = await mk_node(session, "n"), await mk_node(session, "o")
    kinds = ["transport", "server", "auth", "read_only", "credential", "bad_request", "conflict"]
    users = [await mk_user(session, f"u{i}") for i in range(len(kinds))]
    for user, kind in zip(users, kinds, strict=True):
        await mk_state(session, node, user, next_attempt_at=NOW + 300, last_error_class=kind)
    await mk_state(
        session, other, users[0], next_attempt_at=NOW + 300, last_error_class="transport"
    )
    released = await release_node_retries(session, node.id)
    assert released == 5
    for user, kind in zip(users, kinds, strict=True):
        row = await state_of(session, node, user)
        assert (row.next_attempt_at is None) is (
            kind in {"transport", "server", "auth", "read_only", "credential"}
        )
    assert (await state_of(session, other, users[0])).next_attempt_at == NOW + 300


# ---------------------------------------------------------------------------
# Tombstones
# ---------------------------------------------------------------------------


async def test_a_tombstone_is_pending_until_every_node_confirms_absence(
    session: AsyncSession,
) -> None:
    a, b = await mk_node(session, "a"), await mk_node(session, "b")
    gone = await mk_user(session, "gone", status="deleted")
    await mk_state(session, a, gone, obs_present=False)
    await mk_state(session, b, gone, obs_present=True)
    pending = await pending_tombstones(session)
    assert [(t.username, t.pending_nodes) for t in pending] == [("gone", (b.id,))]
    assert await tombstone_cleared(session, gone.id) is False
    row = await state_of(session, b, gone)
    row.obs_present = False
    await session.flush()
    assert await pending_tombstones(session) == []
    assert await tombstone_cleared(session, gone.id) is True


async def test_unknown_presence_keeps_the_tombstone(session: AsyncSession) -> None:
    node = await mk_node(session)
    gone = await mk_user(session, "gone", status="deleted")
    await mk_state(session, node, gone, obs_present=None)
    assert await tombstone_cleared(session, gone.id) is False
    assert [t.user_id for t in await pending_tombstones(session)] == [gone.id]


async def test_removed_nodes_do_not_hold_a_tombstone(session: AsyncSession) -> None:
    node = await mk_node(session, "r", status="removed")
    gone = await mk_user(session, "gone", status="deleted")
    await mk_state(session, node, gone, obs_present=True)
    assert await tombstone_cleared(session, gone.id) is True
    assert await pending_tombstones(session) == []


async def test_only_deleted_users_are_tombstones(session: AsyncSession) -> None:
    node = await mk_node(session)
    live = await mk_user(session, "live")
    await mk_state(session, node, live, obs_present=True)
    assert await pending_tombstones(session) == []


async def test_pending_tombstones_are_bounded_and_ordered(session: AsyncSession) -> None:
    node = await mk_node(session)
    users = [await mk_user(session, f"g{i}", status="deleted") for i in range(5)]
    for user in users:
        await mk_state(session, node, user, obs_present=True)
    listed = await pending_tombstones(session, limit=3)
    assert [t.user_id for t in listed] == [u.id for u in users[:3]]


async def test_a_deleted_user_without_any_state_row_is_cleared(session: AsyncSession) -> None:
    gone = await mk_user(session, "gone", status="deleted")
    assert await tombstone_cleared(session, gone.id) is True
