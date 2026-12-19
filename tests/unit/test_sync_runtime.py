"""``SyncRuntime``: the projected mass-change checks, permissions and the clock guard (no DB)."""

from __future__ import annotations

import pytest

from mtpanel.domain.guard import MassChangeGuard
from mtpanel.domain.sync_queue import UserCounts
from mtpanel.domain.sync_runtime import GuardDecision, SyncRuntime

NOW = 1_800_000_000
NODE = 1
OTHER = 2
BIG = UserCounts(total=1000, active=1000)  # limits: 10 deletes, 100 disables
SMALL = UserCounts(total=100, active=100)  # limits: 3 deletes, 20 disables


def fill_deletes(runtime: SyncRuntime, count: int, *, node: int = NODE, at: int = NOW) -> None:
    for user_id in range(1, count + 1):
        assert runtime.record_delete(node, at, user_id) is True


def fill_disables(runtime: SyncRuntime, count: int, *, node: int = NODE, at: int = NOW) -> None:
    for user_id in range(1, count + 1):
        assert runtime.record_disable(node, at, None, user_id) is True


# ---------------------------------------------------------------------------
# Deletes: more than max(3, 1 %) trips; the event that would exceed is refused
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("counts", "limit"),
    [
        (BIG, 10),
        (SMALL, 3),
        (UserCounts(total=0, active=0), 3),
        (UserCounts(total=300, active=0), 3),
    ],
)
def test_the_event_over_the_delete_limit_is_refused(counts: UserCounts, limit: int) -> None:
    runtime = SyncRuntime()
    for done in range(limit):
        decision = runtime.precheck_delete(NODE, NOW, 100 + done, counts)
        assert decision.allowed, done
        assert decision.counted is True
        assert decision.count == done + 1
        assert decision.limit == limit
        runtime.record_delete(NODE, NOW, 100 + done)
    refused = runtime.precheck_delete(NODE, NOW, 999, counts)
    assert refused.allowed is False
    assert refused.reason == "mass_delete"
    assert (refused.kind, refused.count) == ("delete", limit + 1)


def test_the_delete_limit_scales_with_one_percent_of_the_users() -> None:
    runtime = SyncRuntime()
    big = UserCounts(total=5000, active=5000)  # 1 % = 50
    fill_deletes(runtime, 50)
    assert runtime.precheck_delete(NODE, NOW, 999, big).allowed is False
    runtime2 = SyncRuntime()
    fill_deletes(runtime2, 49)
    assert runtime2.precheck_delete(NODE, NOW, 999, big).allowed is True


def test_a_refused_precheck_records_nothing() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 3)
    for _ in range(5):
        assert runtime.precheck_delete(NODE, NOW, 999, SMALL).allowed is False
    assert runtime.guard.counts(NODE, NOW).deletes == 3


def test_prechecks_alone_never_fill_the_window() -> None:
    runtime = SyncRuntime()
    for user_id in range(50):
        assert runtime.precheck_delete(NODE, NOW, user_id, SMALL).count == 1
    assert runtime.guard.counts(NODE, NOW).deletes == 0


# ---------------------------------------------------------------------------
# Disables
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("counts", "limit"), [(BIG, 100), (SMALL, 20), (UserCounts(5, 5), 20)])
def test_the_event_over_the_disable_limit_is_refused(counts: UserCounts, limit: int) -> None:
    runtime = SyncRuntime()
    fill_disables(runtime, limit)
    assert runtime.guard.counts(NODE, NOW).disables == limit
    refused = runtime.precheck_disable(NODE, NOW, 999, None, counts)
    assert refused.allowed is False
    assert refused.reason == "mass_disable"
    assert (refused.kind, refused.count, refused.limit) == ("disable", limit + 1, limit)
    almost = SyncRuntime()
    fill_disables(almost, limit - 1)
    assert almost.precheck_disable(NODE, NOW, 999, None, counts).allowed is True


def test_the_disable_limit_scales_with_ten_percent_of_the_active_users() -> None:
    runtime = SyncRuntime()
    fill_disables(runtime, 200)
    counts = UserCounts(total=2000, active=2000)  # 10 % = 200
    assert runtime.precheck_disable(NODE, NOW, 999, None, counts).allowed is False
    assert runtime.precheck_disable(NODE, NOW, 999, None, UserCounts(2001, 2010)).allowed is True


@pytest.mark.parametrize(
    ("expires_at", "counted"),
    [
        (None, True),  # no expiry: a real disable
        (NOW + 1, True),  # still in the future by one second
        (NOW, False),  # expiring exactly now: an expiry cut
        (NOW - 1, False),
        (NOW - 86400, False),
    ],
)
def test_expiry_cuts_are_not_counted(expires_at: int | None, counted: bool) -> None:
    runtime = SyncRuntime()
    fill_disables(runtime, 20)
    decision = runtime.precheck_disable(NODE, NOW, 999, expires_at, SMALL)
    assert decision.counted is counted
    assert decision.allowed is (not counted)
    assert runtime.record_disable(NODE, NOW, expires_at, 999) is counted


def test_a_mass_of_expiry_cuts_never_trips_the_guard() -> None:
    runtime = SyncRuntime()
    for user_id in range(500):
        decision = runtime.precheck_disable(NODE, NOW, user_id, NOW - 1, SMALL)
        assert decision.allowed
        runtime.record_disable(NODE, NOW, NOW - 1, user_id)
    assert runtime.guard.counts(NODE, NOW).disables == 0


def test_deletes_and_disables_have_separate_windows() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 3)
    assert runtime.precheck_delete(NODE, NOW, 999, SMALL).allowed is False
    assert runtime.precheck_disable(NODE, NOW, 999, None, SMALL).allowed is True


def test_nodes_have_separate_windows() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 3, node=NODE)
    assert runtime.precheck_delete(NODE, NOW, 999, SMALL).allowed is False
    assert runtime.precheck_delete(OTHER, NOW, 999, SMALL).allowed is True


def test_events_leave_the_window_after_ten_minutes() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 3)
    assert runtime.precheck_delete(NODE, NOW + 599, 999, SMALL).allowed is False
    assert runtime.precheck_delete(NODE, NOW + 600, 999, SMALL).allowed is True


# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------


def test_allow_permits_everything_on_the_node_for_thirty_minutes() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 3)
    assert runtime.precheck_delete(NODE, NOW, 999, SMALL).allowed is False
    until = runtime.allow(NODE, NOW)
    assert until == NOW + 1800
    for user_id in range(1000, 1050):
        decision = runtime.precheck_delete(NODE, NOW + 1, user_id, SMALL)
        assert (decision.allowed, decision.counted) == (True, False)
        assert runtime.record_delete(NODE, NOW + 1, user_id) is False
    assert runtime.check(NODE, NOW + 1, SMALL).ok
    assert runtime.precheck_delete(OTHER, NOW + 1, 1, SMALL).counted is True  # other nodes: no


@pytest.mark.parametrize(("later", "permitted"), [(1799, True), (1800, False), (1801, False)])
def test_the_permission_lapses_at_thirty_minutes(later: int, permitted: bool) -> None:
    runtime = SyncRuntime()
    runtime.allow(NODE, NOW)
    decision = runtime.precheck_delete(NODE, NOW + later, 1, SMALL)
    assert decision.counted is (not permitted)


def test_allow_forgets_the_events_recorded_so_far() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 3)
    runtime.allow(NODE, NOW)
    assert runtime.guard.counts(NODE, NOW).deletes == 0
    assert runtime.precheck_delete(NODE, NOW + 1801, 999, SMALL).allowed is True


def test_allow_set_covers_one_event_per_announced_user() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 3)
    until = runtime.allow_set(NODE, [500, 501], NOW)
    assert until == NOW + 1800
    first = runtime.precheck_delete(NODE, NOW, 500, SMALL)
    assert (first.allowed, first.counted) == (True, False)
    assert runtime.record_delete(NODE, NOW, 500) is False  # consumes the grant
    again = runtime.precheck_delete(NODE, NOW, 500, SMALL)  # a second event of the same user
    assert (again.allowed, again.counted) == (False, True)
    other = runtime.precheck_delete(NODE, NOW, 777, SMALL)  # a user that was not announced
    assert other.allowed is False


def test_a_bulk_operation_that_does_more_than_announced_still_trips() -> None:
    runtime = SyncRuntime()
    runtime.allow_set(NODE, range(1, 11), NOW)
    for user_id in range(1, 11):
        assert runtime.precheck_delete(NODE, NOW, user_id, SMALL).allowed
        runtime.record_delete(NODE, NOW, user_id)
    tripped_at = None
    for user_id in range(11, 30):
        if not runtime.precheck_delete(NODE, NOW, user_id, SMALL).allowed:
            tripped_at = user_id
            break
        runtime.record_delete(NODE, NOW, user_id)
    assert tripped_at == 14  # three more unannounced deletes are tolerated, the fourth trips


def test_allow_set_grants_lapse_after_thirty_minutes() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 3)
    runtime.allow_set(NODE, [500], NOW)
    assert runtime.precheck_delete(NODE, NOW + 1799, 500, SMALL).counted is False
    assert runtime.precheck_delete(NODE, NOW + 1800, 500, SMALL).counted is True


def test_allow_set_applies_to_disables_too() -> None:
    runtime = SyncRuntime()
    fill_disables(runtime, 20)
    runtime.allow_set(NODE, [500], NOW)
    decision = runtime.precheck_disable(NODE, NOW, 500, None, SMALL)
    assert (decision.allowed, decision.counted) == (True, False)


def test_forget_drops_the_node_state() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 3)
    runtime.allow(OTHER, NOW)
    runtime.forget(NODE)
    runtime.forget(OTHER)
    assert runtime.guard.counts(NODE, NOW).deletes == 0
    assert runtime.guard.is_allowed(OTHER, NOW) is False


def test_check_reports_the_guards_verdict() -> None:
    runtime = SyncRuntime()
    fill_deletes(runtime, 4)
    verdict = runtime.check(NODE, NOW, SMALL)
    assert verdict.tripped
    assert verdict.reason == "mass_delete"


def test_custom_guard_thresholds_are_honoured() -> None:
    runtime = SyncRuntime(MassChangeGuard(min_deletes=1, delete_percent=0.0))
    assert runtime.precheck_delete(NODE, NOW, 1, SMALL).allowed
    runtime.record_delete(NODE, NOW, 1)
    assert not runtime.precheck_delete(NODE, NOW, 2, SMALL).allowed


def test_the_decision_object_is_immutable() -> None:
    decision = GuardDecision(allowed=True, counted=False, kind="delete")
    with pytest.raises(AttributeError):
        decision.allowed = False  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Clock guard (pure part: the hysteresis state)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("skews", "suspended"),
    [
        ([0.0], False),
        ([-59.9], False),
        ([-60.0], False),  # exactly 60 s ahead is still fine
        ([-60.1], True),
        ([-61.0, -61.0, 5.0], True),  # the median decides, not the worst node
        ([-300.0, 0.0, 0.0], False),  # one wild node among sane ones
        ([120.0], False),  # a panel clock behind the node never suspends
    ],
)
def test_the_panel_is_suspended_when_ahead_of_the_median_by_over_a_minute(
    skews: list[float], suspended: bool
) -> None:
    assert SyncRuntime().clock_guard(NOW, skews).suspended is suspended


def test_the_clock_guard_has_hysteresis() -> None:
    runtime = SyncRuntime()
    assert runtime.clock_guard(NOW, [-61.0]).suspended is True
    assert runtime.clock_guard(NOW, [-45.0]).suspended is True  # between 30 and 60: stays
    assert runtime.clock_guard(NOW, [-30.0]).suspended is True  # exactly 30: still suspended
    assert runtime.clock_guard(NOW, [-29.9]).suspended is False
    assert runtime.clock_guard(NOW, [-45.0]).suspended is False  # and stays resumed


def test_no_skew_data_keeps_the_previous_state() -> None:
    runtime = SyncRuntime()
    assert runtime.clock_guard(NOW, []).suspended is False
    runtime.clock_guard(NOW, [-100.0])
    assert runtime.clock_guard(NOW, []).suspended is True


def test_custom_clock_thresholds() -> None:
    runtime = SyncRuntime(clock_threshold_s=10.0, clock_recovery_s=5.0)
    assert runtime.clock_guard(NOW, [-11.0]).suspended is True
    assert runtime.clock_guard(NOW, [-4.0]).suspended is False
