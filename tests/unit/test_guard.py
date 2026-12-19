"""Unit tests for mtpanel.domain.guard: mass-change guard and clock guard (design 5.6).

Every time is passed in as an integer: there is no clock and no sleeping.
"""

from __future__ import annotations

import math
from dataclasses import FrozenInstanceError

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.guard import (
    ClockReason,
    ClockVerdict,
    GuardVerdict,
    MassChangeGuard,
    TripReason,
    WindowCounts,
    clock_guard,
    global_pause_needed,
)

PROP = settings(max_examples=300, deadline=None, derandomize=True)
T0 = 1_800_000_000
NODE = 1
OTHER = 2
FUTURE = T0 + 10_000_000  # an expires_at far in the future


def deletes(guard: MassChangeGuard, n: int, *, node: int = NODE, now: int = T0) -> None:
    for _ in range(n):
        guard.record_delete(node, now)


def disables(
    guard: MassChangeGuard, n: int, *, node: int = NODE, now: int = T0, expires: int | None = FUTURE
) -> None:
    for _ in range(n):
        guard.record_disable(node, now, expires)


# ---------------------------------------------------------------------------
# Delete threshold: more than max(3, 1 % of all users)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("total_users", "limit"),
    [
        (0, 3),
        (1, 3),
        (100, 3),
        (299, 3),
        (300, 3),  # 1 % is exactly 3.0
        (301, 3.01),
        (350, 3.5),
        (399, 3.99),
        (400, 4),
        (401, 4.01),
        (1000, 10),
        (1050, 10.5),
        (1099, 10.99),
        (1100, 11),
        (10_000, 100),
    ],
)
def test_delete_threshold_table(total_users: int, limit: float) -> None:
    ok_count = math.floor(limit)  # strictly more than the limit trips; the floor is the last ok
    guard = MassChangeGuard()
    deletes(guard, ok_count)
    ok = guard.check(NODE, T0, 10, total_users)
    assert ok.ok
    assert ok.delete_limit == pytest.approx(limit)
    assert ok.deletes == ok_count
    guard.record_delete(NODE, T0)
    over = guard.check(NODE, T0, 10, total_users)
    assert over.tripped
    assert over.reasons == (TripReason.MASS_DELETE,)
    assert over.reason == "mass_delete"
    assert over.deletes == ok_count + 1


def test_exactly_at_the_delete_threshold_is_still_ok() -> None:
    guard = MassChangeGuard()
    deletes(guard, 10)
    assert guard.check(NODE, T0, 1000, 1000).ok  # 10 == max(3, 10)
    deletes(guard, 1)
    assert guard.check(NODE, T0, 1000, 1000).tripped  # 11 > 10


def test_delete_threshold_is_scaled_by_all_users_not_active_users() -> None:
    guard = MassChangeGuard()
    deletes(guard, 5)
    # total 1000 -> limit 10: ok. (Scaling by 10 active users would give 3: tripped.)
    assert guard.check(NODE, T0, 10, 1000).ok
    assert guard.check(NODE, T0, 10, 100).tripped  # total 100 -> limit 3
    assert guard.check(NODE, T0, 1000, 100).tripped


# ---------------------------------------------------------------------------
# Disable threshold: more than max(20, 10 % of active users)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("active_users", "limit"),
    [
        (0, 20),
        (50, 20),
        (199, 20),
        (200, 20),  # 10 % is exactly 20.0
        (201, 20.1),
        (209, 20.9),
        (210, 21),
        (255, 25.5),
        (1000, 100),
        (1005, 100.5),
        (10_000, 1000),
    ],
)
def test_disable_threshold_table(active_users: int, limit: float) -> None:
    ok_count = math.floor(limit)
    guard = MassChangeGuard()
    disables(guard, ok_count)
    ok = guard.check(NODE, T0, active_users, 5000)
    assert ok.ok
    assert ok.disable_limit == pytest.approx(limit)
    assert ok.disables == ok_count
    disables(guard, 1)
    over = guard.check(NODE, T0, active_users, 5000)
    assert over.tripped
    assert over.reasons == (TripReason.MASS_DISABLE,)
    assert over.reason == "mass_disable"


def test_disable_threshold_is_scaled_by_active_users_not_total_users() -> None:
    guard = MassChangeGuard()
    disables(guard, 50)
    assert guard.check(NODE, T0, 1000, 100).ok  # limit 100 from the 1000 active users
    assert guard.check(NODE, T0, 100, 1000).tripped  # limit 20 from the 100 active users


def test_both_thresholds_can_trip_together() -> None:
    guard = MassChangeGuard()
    deletes(guard, 4)
    disables(guard, 21)
    verdict = guard.check(NODE, T0, 100, 100)
    assert verdict.reasons == (TripReason.MASS_DELETE, TripReason.MASS_DISABLE)
    assert verdict.reason == "mass_delete+mass_disable"
    assert verdict.tripped
    assert not verdict.ok


def test_deletes_and_disables_are_counted_separately() -> None:
    guard = MassChangeGuard()
    deletes(guard, 3)
    disables(guard, 20)
    assert guard.check(NODE, T0, 100, 100).ok  # 3 <= 3 and 20 <= 20
    assert guard.counts(NODE, T0) == WindowCounts(deletes=3, disables=20)


def test_a_fresh_guard_is_ok_and_reports_its_limits() -> None:
    verdict = MassChangeGuard().check(NODE, T0, 0, 0)
    assert verdict == GuardVerdict(
        reasons=(), deletes=0, delete_limit=3.0, disables=0, disable_limit=20.0, permitted=False
    )
    assert verdict.ok
    assert not verdict.tripped
    assert verdict.reason == ""


# ---------------------------------------------------------------------------
# The sliding window: half open, exactly 600 seconds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("age", "counted"),
    [(0, True), (1, True), (300, True), (599, True), (600, False), (601, False), (10_000, False)],
)
def test_window_boundary_for_deletes(age: int, counted: bool) -> None:
    guard = MassChangeGuard()
    guard.record_delete(NODE, T0)
    assert guard.counts(NODE, T0 + age).deletes == (1 if counted else 0)


@pytest.mark.parametrize(("age", "counted"), [(0, True), (599, True), (600, False), (601, False)])
def test_window_boundary_for_disables(age: int, counted: bool) -> None:
    guard = MassChangeGuard()
    guard.record_disable(NODE, T0, None)
    assert guard.counts(NODE, T0 + age).disables == (1 if counted else 0)


def test_trip_clears_exactly_when_the_oldest_event_leaves_the_window() -> None:
    guard = MassChangeGuard()
    for offset in range(4):  # four deletes at T0, T0+1, T0+2, T0+3: the fourth trips (limit 3)
        guard.record_delete(NODE, T0 + offset)
    assert guard.check(NODE, T0 + 3, 100, 100).tripped
    assert guard.check(NODE, T0 + 599, 100, 100).tripped  # all four inside
    assert guard.check(NODE, T0 + 600, 100, 100).ok  # T0 left: three remain
    assert guard.counts(NODE, T0 + 600).deletes == 3
    assert guard.counts(NODE, T0 + 603).deletes == 0


def test_a_sustained_trickle_inside_the_window_trips_but_a_slow_one_does_not() -> None:
    fast = MassChangeGuard()
    for i in range(4):
        fast.record_delete(NODE, T0 + i * 100)  # four in 300 s
    assert fast.check(NODE, T0 + 300, 100, 100).tripped
    slow = MassChangeGuard()
    for i in range(10):
        slow.record_delete(NODE, T0 + i * 200)  # one every 200 s: at most 3 in any 600 s window
        assert slow.check(NODE, T0 + i * 200, 100, 100).ok


def test_events_stamped_in_the_future_keep_counting() -> None:
    guard = MassChangeGuard()
    deletes(guard, 4, now=T0 + 5000)
    # the clock moved backwards: the events are "in the future" and must not be forgotten
    assert guard.check(NODE, T0, 100, 100).tripped
    assert guard.counts(NODE, T0 + 5000 + 599).deletes == 4
    assert guard.counts(NODE, T0 + 5000 + 600).deletes == 0


def test_custom_window_and_thresholds() -> None:
    guard = MassChangeGuard(
        window_s=60,
        min_deletes=1,
        delete_percent=50.0,
        min_disables=2,
        disable_percent=25.0,
    )
    guard.record_delete(NODE, T0)
    assert guard.check(NODE, T0, 4, 2).ok  # limit max(1, 1.0) = 1
    guard.record_delete(NODE, T0)
    assert guard.check(NODE, T0, 4, 2).tripped
    assert guard.check(NODE, T0 + 59, 4, 2).tripped
    assert guard.check(NODE, T0 + 60, 4, 2).ok  # window of 60 s
    disables(guard, 2, now=T0 + 100)
    assert guard.check(NODE, T0 + 100, 8, 2).ok  # limit max(2, 2.0) = 2
    disables(guard, 1, now=T0 + 100)
    assert guard.check(NODE, T0 + 100, 8, 2).tripped
    assert guard.check(NODE, T0 + 100, 100, 2).ok  # limit 25


@pytest.mark.parametrize(
    "kwargs",
    [
        {"window_s": 0},
        {"window_s": -1},
        {"permission_s": 0},
        {"min_deletes": -1},
        {"min_disables": -1},
        {"delete_percent": -0.1},
        {"disable_percent": -1.0},
        {"delete_percent": float("nan")},
        {"disable_percent": float("inf")},
        {"global_pause_nodes": 0},
    ],
)
def test_constructor_rejects_nonsense(kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError, match=r"."):
        MassChangeGuard(**kwargs)  # type: ignore[arg-type]


def test_defaults_are_the_design_values() -> None:
    guard = MassChangeGuard()
    # 1000 users: max(3, 10) deletes; 1000 active: max(20, 100) disables
    verdict = guard.check(NODE, T0, 1000, 1000)
    assert verdict.delete_limit == 10
    assert verdict.disable_limit == 100
    assert guard.check(NODE, T0, 0, 0).delete_limit == 3
    assert guard.check(NODE, T0, 0, 0).disable_limit == 20
    assert guard.allow(NODE, T0) == T0 + 1800
    guard.record_delete(NODE, T0 + 1799)
    assert guard.counts(NODE, T0 + 1799).deletes == 0  # still inside the permission
    guard.record_delete(NODE, T0 + 1800)
    assert guard.counts(NODE, T0 + 1800).deletes == 1
    guard.record_delete(NODE, T0 + 2400 - 1)
    assert guard.counts(NODE, T0 + 2400 - 1).deletes == 2  # 599 s apart: one window
    assert guard.counts(NODE, T0 + 2400).deletes == 1  # the one at +1800 just left


# ---------------------------------------------------------------------------
# What counts: expiry cuts do not
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expires_at", "counted"),
    [
        (None, True),  # no expiry: a genuine disable
        (T0 + 1, True),  # still in the future by one second
        (FUTURE, True),
        (T0, False),  # exactly now: the cut instant itself
        (T0 - 1, False),
        (T0 - 86_400, False),
    ],
)
def test_record_disable_counts_only_non_expiry_disables(
    expires_at: int | None, counted: bool
) -> None:
    guard = MassChangeGuard()
    assert guard.record_disable(NODE, T0, expires_at) is counted
    assert guard.counts(NODE, T0).disables == (1 if counted else 0)


def test_a_mass_expiry_cut_never_trips_the_guard() -> None:
    guard = MassChangeGuard()
    for i in range(1000):
        guard.record_disable(NODE, T0 + i, T0 - 1)  # expired a second ago
    assert guard.counts(NODE, T0 + 1000).disables == 0
    assert guard.check(NODE, T0 + 1000, 1000, 1000).ok


def test_expiry_cuts_do_not_dilute_real_disables() -> None:
    guard = MassChangeGuard()
    disables(guard, 20)
    for _ in range(500):
        guard.record_disable(NODE, T0, T0 - 5)
    assert guard.check(NODE, T0, 100, 100).ok
    disables(guard, 1)
    assert guard.check(NODE, T0, 100, 100).tripped


def test_record_methods_report_whether_the_event_was_counted() -> None:
    guard = MassChangeGuard()
    assert guard.record_delete(NODE, T0) is True
    assert guard.record_disable(NODE, T0, None) is True
    assert guard.record_disable(NODE, T0, T0) is False


# ---------------------------------------------------------------------------
# Per node isolation
# ---------------------------------------------------------------------------


def test_nodes_are_independent() -> None:
    guard = MassChangeGuard()
    deletes(guard, 4, node=NODE)
    assert guard.check(NODE, T0, 100, 100).tripped
    assert guard.check(OTHER, T0, 100, 100).ok
    assert guard.counts(OTHER, T0) == WindowCounts(0, 0)
    guard.allow(OTHER, T0)
    assert guard.check(NODE, T0, 100, 100).tripped  # the other node's allow is not ours
    assert not guard.is_allowed(NODE, T0)
    assert guard.is_allowed(OTHER, T0)


def test_forget_drops_everything_about_a_node() -> None:
    guard = MassChangeGuard()
    deletes(guard, 4)
    guard.allow(OTHER, T0)
    guard.allow_set(NODE, T0, [1, 2])
    guard.forget(NODE)
    assert guard.counts(NODE, T0) == WindowCounts(0, 0)
    assert guard.granted_ids(NODE, T0) == frozenset()
    assert guard.is_allowed(OTHER, T0)
    guard.forget(99)  # unknown node: no error


def test_read_only_queries_on_unknown_nodes_do_not_create_state() -> None:
    guard = MassChangeGuard()
    for node in range(1000):
        guard.check(node, T0, 10, 10)
        guard.counts(node, T0)
        guard.is_allowed(node, T0)
        guard.granted_ids(node, T0)
    assert guard._nodes == {}


# ---------------------------------------------------------------------------
# allow(): the "Разрешить" button, 30 minutes
# ---------------------------------------------------------------------------


def test_allow_lifts_the_trip_for_thirty_minutes() -> None:
    guard = MassChangeGuard()
    deletes(guard, 4)
    assert guard.check(NODE, T0, 100, 100).tripped
    until = guard.allow(NODE, T0 + 10)
    assert until == T0 + 10 + 1800
    verdict = guard.check(NODE, T0 + 10, 100, 100)
    assert verdict.ok
    assert verdict.permitted
    assert guard.is_allowed(NODE, T0 + 10)


@pytest.mark.parametrize(
    ("elapsed", "allowed"),
    [(0, True), (1, True), (900, True), (1799, True), (1800, False), (1801, False), (7200, False)],
)
def test_allow_expires_at_exactly_thirty_minutes(elapsed: int, allowed: bool) -> None:
    guard = MassChangeGuard()
    guard.allow(NODE, T0)
    assert guard.is_allowed(NODE, T0 + elapsed) is allowed
    assert guard.check(NODE, T0 + elapsed, 100, 100).permitted is allowed


def test_allow_forgets_the_events_that_caused_the_trip() -> None:
    guard = MassChangeGuard()
    deletes(guard, 50)
    disables(guard, 50)
    guard.allow(NODE, T0)
    assert guard.counts(NODE, T0) == WindowCounts(0, 0)
    # once the permission lapses the node starts with a clean window, not a re-trip
    assert guard.check(NODE, T0 + 1800, 100, 100).ok
    assert guard.check(NODE, T0 + 1800, 100, 100).deletes == 0


def test_nothing_is_counted_while_the_permission_is_valid() -> None:
    guard = MassChangeGuard()
    guard.allow(NODE, T0)
    assert guard.record_delete(NODE, T0 + 1) is False
    assert guard.record_disable(NODE, T0 + 2, None) is False
    deletes(guard, 100, now=T0 + 3)
    assert guard.counts(NODE, T0 + 3) == WindowCounts(0, 0)
    assert guard.check(NODE, T0 + 3, 100, 100).ok


def test_the_guard_protects_again_after_the_permission_lapses() -> None:
    guard = MassChangeGuard()
    guard.allow(NODE, T0)
    deletes(guard, 100, now=T0 + 100)  # allowed, not counted
    assert guard.record_delete(NODE, T0 + 1800) is True
    deletes(guard, 3, now=T0 + 1800)
    assert guard.check(NODE, T0 + 1800, 100, 100).tripped  # 4 > 3


def test_allow_can_be_renewed_and_returns_the_new_expiry() -> None:
    guard = MassChangeGuard()
    first = guard.allow(NODE, T0)
    second = guard.allow(NODE, T0 + 1000)
    assert (first, second) == (T0 + 1800, T0 + 2800)
    assert guard.is_allowed(NODE, T0 + 2799)
    assert not guard.is_allowed(NODE, T0 + 2800)


def test_custom_permission_length() -> None:
    guard = MassChangeGuard(permission_s=60)
    assert guard.allow(NODE, T0) == T0 + 60
    assert guard.is_allowed(NODE, T0 + 59)
    assert not guard.is_allowed(NODE, T0 + 60)


# ---------------------------------------------------------------------------
# allow_set(): a bulk operation announces its own set
# ---------------------------------------------------------------------------


def test_allow_set_covers_each_announced_user_once() -> None:
    guard = MassChangeGuard()
    until = guard.allow_set(NODE, T0, [10, 11, 12])
    assert until == T0 + 1800
    assert guard.granted_ids(NODE, T0) == {10, 11, 12}
    assert guard.record_delete(NODE, T0, user_id=10) is False
    assert guard.granted_ids(NODE, T0) == {11, 12}
    assert guard.record_delete(NODE, T0, user_id=10) is True  # the grant was one-shot
    assert guard.counts(NODE, T0).deletes == 1
    assert guard.record_disable(NODE, T0, None, user_id=11) is False
    assert guard.counts(NODE, T0).disables == 0


def test_events_without_a_user_id_or_of_other_users_are_counted() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, [10])
    assert guard.record_delete(NODE, T0) is True
    assert guard.record_delete(NODE, T0, user_id=99) is True
    assert guard.granted_ids(NODE, T0) == {10}


def test_a_bulk_operation_larger_than_announced_still_trips() -> None:
    guard = MassChangeGuard()
    announced = list(range(500))
    guard.allow_set(NODE, T0, announced)
    for user_id in announced:
        guard.record_delete(NODE, T0, user_id=user_id)
    assert guard.check(NODE, T0, 1000, 1000).ok
    assert guard.counts(NODE, T0).deletes == 0
    for user_id in range(500, 504):  # four more than the limit of 3, not announced
        guard.record_delete(NODE, T0, user_id=user_id)
    assert guard.check(NODE, T0, 1000, 100).tripped


def test_a_bulk_operation_exactly_as_announced_never_trips() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, range(200))
    for user_id in range(200):
        guard.record_delete(NODE, T0 + user_id, user_id=user_id)
        assert guard.check(NODE, T0 + user_id, 1000, 1000).ok


def test_allow_set_grants_lapse_after_the_permission_time() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, [1])
    assert guard.granted_ids(NODE, T0 + 1799) == {1}
    assert guard.granted_ids(NODE, T0 + 1800) == frozenset()
    assert guard.record_delete(NODE, T0 + 1800, user_id=1) is True


def test_allow_set_boundary_for_recording() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, [1, 2])
    assert guard.record_delete(NODE, T0 + 1799, user_id=1) is False  # still valid
    assert guard.record_delete(NODE, T0 + 1800, user_id=2) is True  # lapsed exactly now


def test_allow_set_again_extends_and_merges() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, [1, 2])
    guard.allow_set(NODE, T0 + 1000, [2, 3])
    assert guard.granted_ids(NODE, T0 + 1000) == {1, 2, 3}
    assert guard.granted_ids(NODE, T0 + 1800) == {2, 3}  # 1 lapsed, 2 and 3 live until +2800
    assert guard.granted_ids(NODE, T0 + 2800) == frozenset()


def test_allow_set_is_per_node_and_does_not_make_the_node_allowed() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, [1])
    assert guard.record_delete(OTHER, T0, user_id=1) is True
    assert not guard.is_allowed(NODE, T0)
    deletes(guard, 4)
    assert guard.check(NODE, T0, 100, 100).tripped


def test_an_expiry_cut_does_not_consume_a_grant() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, [7])
    assert guard.record_disable(NODE, T0, T0 - 1, user_id=7) is False  # a cut: not counted anyway
    assert guard.granted_ids(NODE, T0) == {7}  # and the grant is still there


def test_allow_set_with_an_empty_set_grants_nothing() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, [])
    assert guard.granted_ids(NODE, T0) == frozenset()
    assert guard.record_delete(NODE, T0, user_id=1) is True


def test_node_wide_allow_does_not_consume_grants() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, [5])
    guard.allow(NODE, T0)
    assert guard.record_delete(NODE, T0 + 1, user_id=5) is False
    assert guard.granted_ids(NODE, T0 + 1) == {5}  # covered by the node-wide permission instead


# ---------------------------------------------------------------------------
# Global pause: two nodes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tripped", "needed"),
    [
        ([], False),
        ([1], False),
        ([1, 1], False),  # the same node twice is one node
        ([1, 2], True),
        ([2, 1, 1], True),
        ([1, 2, 3], True),
        ((n for n in [4]), False),
        ({5, 6}, True),
    ],
)
def test_global_pause_needed(tripped: object, needed: bool) -> None:
    assert global_pause_needed(tripped) is needed  # type: ignore[arg-type]
    assert MassChangeGuard().global_pause_needed(tripped) is needed  # type: ignore[arg-type]


def test_global_pause_threshold_is_configurable() -> None:
    assert global_pause_needed([1, 2], threshold=3) is False
    assert global_pause_needed([1, 2, 3], threshold=3) is True
    assert MassChangeGuard(global_pause_nodes=3).global_pause_needed([1, 2]) is False
    assert MassChangeGuard(global_pause_nodes=1).global_pause_needed([7]) is True


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("now", [True, 1.5, "1", None])
def test_times_must_be_ints(now: object) -> None:
    guard = MassChangeGuard()
    for call in (
        lambda: guard.record_delete(NODE, now),  # type: ignore[arg-type]
        lambda: guard.record_disable(NODE, now, None),  # type: ignore[arg-type]
        lambda: guard.check(NODE, now, 1, 1),  # type: ignore[arg-type]
        lambda: guard.counts(NODE, now),  # type: ignore[arg-type]
        lambda: guard.allow(NODE, now),  # type: ignore[arg-type]
        lambda: guard.allow_set(NODE, now, [1]),  # type: ignore[arg-type]
        lambda: guard.is_allowed(NODE, now),  # type: ignore[arg-type]
        lambda: guard.granted_ids(NODE, now),  # type: ignore[arg-type]
    ):
        with pytest.raises(ValueError, match=r"^now must be an int epoch second$"):
            call()


@pytest.mark.parametrize(
    ("active", "total", "culprit"),
    [
        (-1, 5, "active_users"),
        (5, -1, "total_users"),
        (True, 5, "active_users"),
        (5, 1.5, "total_users"),
    ],
)
def test_user_counts_must_be_non_negative_ints(active: object, total: object, culprit: str) -> None:
    with pytest.raises(ValueError, match=rf"^{culprit} must be a non-negative int$"):
        MassChangeGuard().check(NODE, T0, active, total)  # type: ignore[arg-type]


@given(
    events=st.lists(st.integers(min_value=0, max_value=1500), max_size=60),
    after=st.integers(min_value=0, max_value=1500),
)
@PROP
def test_counts_equal_the_events_inside_the_window(events: list[int], after: int) -> None:
    """With time moving forward (the worker's normal case) the count is exact."""
    guard = MassChangeGuard()
    ordered = sorted(events)
    for t in ordered:
        guard.record_delete(NODE, T0 + t)
    now = (ordered[-1] if ordered else 0) + after
    got = guard.counts(NODE, T0 + now).deletes
    assert got == sum(1 for t in ordered if now - t < 600)


# ---------------------------------------------------------------------------
# Clock guard
# ---------------------------------------------------------------------------


def test_clock_guard_without_data_keeps_the_previous_state() -> None:
    assert clock_guard(T0, []) == ClockVerdict(False, ClockReason.NO_DATA)
    assert clock_guard(T0, [], suspended=True) == ClockVerdict(True, ClockReason.NO_DATA)
    assert clock_guard(T0, [math.nan, math.inf, -math.inf]).reason is ClockReason.NO_DATA
    assert clock_guard(T0, [math.nan], suspended=True).suspended is True


@pytest.mark.parametrize(
    ("skews", "suspended", "expect_suspended", "reason"),
    [
        # the panel is ahead when the nodes' skew (node - panel) is negative
        ([0.0], False, False, ClockReason.OK),
        ([-59.0], False, False, ClockReason.OK),
        ([-60.0], False, False, ClockReason.OK),  # exactly 60 s ahead: not "more than 60"
        ([-60.001], False, True, ClockReason.PANEL_AHEAD),
        ([-61.0], False, True, ClockReason.PANEL_AHEAD),
        ([-3600.0], False, True, ClockReason.PANEL_AHEAD),
        # the panel behind the nodes never suspends anything
        ([61.0], False, False, ClockReason.OK),
        ([3600.0], False, False, ClockReason.OK),
        # not suspended before: the hysteresis band does not trip
        ([-45.0], False, False, ClockReason.OK),
        # suspended before: stay until strictly below 30 s
        ([-90.0], True, True, ClockReason.PANEL_AHEAD),
        ([-60.0], True, True, ClockReason.RECOVERING),  # inside the band, not above 60
        ([-45.0], True, True, ClockReason.RECOVERING),
        ([-30.0], True, True, ClockReason.RECOVERING),  # exactly 30 s: not yet recovered
        ([-29.999], True, False, ClockReason.OK),
        ([-10.0], True, False, ClockReason.OK),
        ([0.0], True, False, ClockReason.OK),
        ([50.0], True, False, ClockReason.OK),
        ([-61.0], True, True, ClockReason.PANEL_AHEAD),
    ],
)
def test_clock_guard_table(
    skews: list[float], suspended: bool, expect_suspended: bool, reason: ClockReason
) -> None:
    verdict = clock_guard(T0, skews, suspended=suspended)
    assert verdict.suspended is expect_suspended
    assert verdict.reason is reason
    assert verdict.nodes_used == 1


@pytest.mark.parametrize(
    ("skews", "median"),
    [
        ([-100.0, 0.0, 0.0], 0.0),  # one wild node among three: the median is fine
        ([-100.0, -100.0, 0.0], -100.0),
        ([-100.0, -80.0, 5.0], -80.0),
        ([-130.0, 0.0], -65.0),  # even count: mean of the two middle values
        ([-120.0, 0.0], -60.0),
        ([0.0, -120.0, -10.0, -20.0], -15.0),
        ([-70.0], -70.0),
        ([5.0, 3.0, 4.0], 4.0),  # order does not matter
    ],
)
def test_clock_guard_uses_the_median(skews: list[float], median: float) -> None:
    verdict = clock_guard(T0, skews)
    assert verdict.median_node_clock == pytest.approx(T0 + median)
    assert verdict.ahead_s == pytest.approx(-median)
    assert verdict.nodes_used == len(skews)
    assert verdict.suspended is (-median > 60)
    assert clock_guard(T0, list(reversed(skews))) == verdict


def test_clock_guard_ignores_non_finite_skews() -> None:
    verdict = clock_guard(T0, [math.nan, -100.0, math.inf, -90.0])
    assert verdict.nodes_used == 2
    assert verdict.suspended is True
    assert verdict.ahead_s == pytest.approx(95.0)


def test_clock_guard_reports_the_median_clock_of_the_nodes() -> None:
    verdict = clock_guard(1_000_000, [-90.0, -70.0, -80.0])
    assert verdict.median_node_clock == pytest.approx(1_000_000 - 80)
    assert verdict.ahead_s == pytest.approx(80.0)


def test_clock_guard_custom_thresholds() -> None:
    assert clock_guard(T0, [-11.0], threshold_s=10.0, recovery_s=5.0).suspended is True
    assert clock_guard(T0, [-10.0], threshold_s=10.0, recovery_s=5.0).suspended is False
    assert clock_guard(T0, [-5.0], suspended=True, threshold_s=10.0, recovery_s=5.0).suspended
    assert not clock_guard(T0, [-4.9], suspended=True, threshold_s=10.0, recovery_s=5.0).suspended
    assert clock_guard(T0, [-1.0], threshold_s=0.0, recovery_s=0.0).suspended is True


@pytest.mark.parametrize(
    ("threshold", "recovery"), [(30.0, 60.0), (60.0, -1.0), (-1.0, -2.0), (10.0, 10.5)]
)
def test_clock_guard_rejects_inconsistent_thresholds(threshold: float, recovery: float) -> None:
    with pytest.raises(ValueError, match="thresholds"):
        clock_guard(T0, [0.0], threshold_s=threshold, recovery_s=recovery)


def test_clock_guard_equal_thresholds_are_allowed() -> None:
    assert clock_guard(T0, [-10.0], threshold_s=10.0, recovery_s=10.0).suspended is False
    assert clock_guard(T0, [-10.0], suspended=True, threshold_s=10.0, recovery_s=10.0).suspended


@pytest.mark.parametrize("panel_now", [True, 1.5, "1", None])
def test_clock_guard_panel_now_must_be_an_int(panel_now: object) -> None:
    with pytest.raises(ValueError, match=r"^panel_now must be an int epoch second$"):
        clock_guard(panel_now, [0.0])  # type: ignore[arg-type]


def test_clock_guard_recovery_sequence() -> None:
    """A realistic episode: the clock jumps ahead, drifts back, and the guard lets go."""
    state = False
    history = []
    for ahead in [0, 20, 61, 120, 59, 45, 31, 30, 29, 5, 0]:
        verdict = clock_guard(T0, [-float(ahead)], suspended=state)
        state = verdict.suspended
        history.append(state)
    assert history == [
        False,  # 0
        False,  # 20
        True,  # 61: tripped
        True,  # 120
        True,  # 59: inside the band, stays
        True,  # 45
        True,  # 31
        True,  # 30: exactly the recovery threshold is not enough
        False,  # 29: recovered
        False,
        False,
    ]


@given(
    skews=st.lists(
        st.floats(min_value=-500, max_value=500, allow_nan=False), min_size=1, max_size=9
    ),
    suspended=st.booleans(),
)
@PROP
def test_clock_guard_property(skews: list[float], suspended: bool) -> None:
    verdict = clock_guard(T0, skews, suspended=suspended)
    ordered = sorted(skews)
    mid = len(ordered) // 2
    median = ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2
    ahead = -median
    assert verdict.ahead_s == pytest.approx(ahead)
    if suspended:
        assert verdict.suspended == (ahead >= 30.0)
    else:
        assert verdict.suspended == (ahead > 60.0)
    # a panel that is not ahead never suspends, whatever the history
    if ahead <= 0:
        assert verdict.suspended is False


# ---------------------------------------------------------------------------
# Value semantics, defaults and constructor boundaries
# ---------------------------------------------------------------------------


def test_verdict_defaults() -> None:
    assert GuardVerdict() == GuardVerdict(
        reasons=(), deletes=0, delete_limit=0.0, disables=0, disable_limit=0.0, permitted=False
    )
    default = GuardVerdict()
    assert (default.deletes, default.disables, default.delete_limit, default.disable_limit) == (
        0,
        0,
        0.0,
        0.0,
    )
    assert default.permitted is False
    assert default.ok


def test_clock_verdict_defaults() -> None:
    verdict = ClockVerdict(True, ClockReason.OK)
    assert verdict.ahead_s is None
    assert verdict.median_node_clock is None
    assert verdict.nodes_used == 0
    empty = clock_guard(T0, [])
    assert (empty.ahead_s, empty.median_node_clock, empty.nodes_used) == (None, None, 0)


@pytest.mark.parametrize(
    ("value", "attribute"),
    [
        (WindowCounts(1, 2), "deletes"),
        (GuardVerdict(), "reasons"),
        (ClockVerdict(False, ClockReason.OK), "suspended"),
    ],
)
def test_guard_values_are_frozen_and_slotted(value: object, attribute: str) -> None:
    with pytest.raises(FrozenInstanceError):
        setattr(value, attribute, None)
    assert not hasattr(value, "__dict__")


def test_constructor_accepts_the_boundary_values() -> None:
    guard = MassChangeGuard(
        window_s=1,
        permission_s=1,
        min_deletes=0,
        min_disables=0,
        delete_percent=0.0,
        disable_percent=0.0,
        global_pause_nodes=1,
    )
    assert guard.check(NODE, T0, 10, 10).ok  # nothing recorded
    guard.record_delete(NODE, T0)
    assert guard.check(NODE, T0, 10, 10).tripped  # 1 > max(0, 0)
    assert guard.check(NODE, T0 + 1, 10, 10).ok  # a one-second window
    assert guard.allow(NODE, T0 + 1) == T0 + 2
    assert guard.is_allowed(NODE, T0 + 1)
    assert not guard.is_allowed(NODE, T0 + 2)


def test_percentages_scale_the_totals() -> None:
    guard = MassChangeGuard(
        min_deletes=1, delete_percent=50.0, min_disables=1, disable_percent=50.0
    )
    deletes(guard, 5)
    disables(guard, 5)
    ok = guard.check(NODE, T0, 10, 10)
    assert ok.ok
    assert ok.delete_limit == 5.0
    assert ok.disable_limit == 5.0
    deletes(guard, 1)
    assert guard.check(NODE, T0, 10, 10).reasons == (TripReason.MASS_DELETE,)
    disables(guard, 1)
    assert guard.check(NODE, T0, 10, 10).reasons == (
        TripReason.MASS_DELETE,
        TripReason.MASS_DISABLE,
    )


def test_permissions_apply_to_disables_and_lapse_for_them_too() -> None:
    guard = MassChangeGuard()
    guard.allow(NODE, T0)
    assert guard.record_disable(NODE, T0 + 1799, None) is False
    assert guard.record_disable(NODE, T0 + 1800, None) is True
    guard.allow_set(NODE, T0 + 5000, [1, 2])
    assert guard.record_disable(NODE, T0 + 5000 + 1799, None, user_id=1) is False
    assert guard.record_disable(NODE, T0 + 5000 + 1800, None, user_id=2) is True


def test_a_lapsed_grant_is_not_consumed_by_a_later_event() -> None:
    guard = MassChangeGuard()
    guard.allow_set(NODE, T0, [1])
    assert guard.record_delete(NODE, T0 + 1800, user_id=1) is True
    assert guard.granted_ids(NODE, T0 + 1800) == frozenset()


def test_reason_strings_are_the_stable_machine_names() -> None:
    """Stored in ``nodes.sync_paused_reason`` / shown in alerts: renaming one is a migration."""
    assert {r.value for r in TripReason} == {"mass_delete", "mass_disable"}
    assert {r.value: r.name for r in ClockReason} == {
        "ok": "OK",
        "panel_ahead": "PANEL_AHEAD",
        "recovering": "RECOVERING",
        "no_data": "NO_DATA",
    }
    assert str(ClockReason.PANEL_AHEAD) == "panel_ahead"
    assert str(TripReason.MASS_DELETE) == "mass_delete"
