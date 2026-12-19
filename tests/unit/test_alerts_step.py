"""Unit tests of the pure alert state machine ``mtpanel.domain.alerts.step`` (design 9.4).

No database, no clock: every instant is an integer. Tables cover each transition of the
lifecycle and every boundary (exactly at the threshold, one second either side); hypothesis
simulations check the invariants over random histories.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.db.enums import AlertSeverity, AlertState
from mtpanel.domain.alerts import (
    DEFAULT_POLICY,
    LifecyclePolicy,
    LifecycleState,
    Message,
    Step,
    step,
)
from mtpanel.domain.alerts_rules import SuppressReason, severity_rank
from tests.unit.test_alerts_support import (
    CRIT,
    HOUR,
    MIN,
    T0,
    WARN,
    clear,
    met,
    undecided,
)

PROP = settings(max_examples=300, deadline=None, derandomize=True)

REPEAT = DEFAULT_POLICY.repeat_interval_s
COOLDOWN = DEFAULT_POLICY.cooldown_s
FIRING = AlertState.FIRING
PENDING = AlertState.PENDING
RESOLVED = AlertState.RESOLVED


def firing(**changes: Any) -> LifecycleState:
    """A row that fired at ``T0`` and announced it (one fire message)."""
    base: dict[str, Any] = {
        "state": FIRING,
        "severity": CRIT,
        "first_at": T0,
        "last_at": T0,
        "fired_at": T0,
        "transitions": 1,
        "last_notified_at": T0,
        "notify_count": 1,
    }
    return LifecycleState(**(base | changes))


def pending(**changes: Any) -> LifecycleState:
    base: dict[str, Any] = {"state": PENDING, "severity": WARN, "first_at": T0, "last_at": T0}
    return LifecycleState(**(base | changes))


def resolved(**changes: Any) -> LifecycleState:
    """A row that fired at ``T0`` (announced) and resolved at ``T0 + 600`` (announced too)."""
    base: dict[str, Any] = {
        "state": RESOLVED,
        "severity": CRIT,
        "first_at": T0,
        "last_at": T0 + 500,
        "fired_at": T0,
        "resolved_at": T0 + 600,
        "ok_streak": 2,
        "transitions": 2,
        "last_notified_at": T0 + 600,
        "notify_count": 1,
    }
    return LifecycleState(**(base | changes))


def silently_resolved(**changes: Any) -> LifecycleState:
    """Like :func:`resolved`, but the resolve message was not sent (the alert was muted then)."""
    return resolved(**({"last_notified_at": T0} | changes))


def frozen(**kwargs: Any) -> Any:
    return met(suppress=SuppressReason.PAUSED, **kwargs)


def kinds(result: Step) -> list[str]:
    return [m.kind for m in result.messages]


# ---------------------------------------------------------------------------
# A new episode
# ---------------------------------------------------------------------------


def test_new_condition_without_wait_fires_at_once() -> None:
    result = step(None, met(severity=CRIT), T0)
    assert result.new_row
    assert not result.delete
    assert result.refresh
    assert result.state == LifecycleState(
        state=FIRING,
        severity=CRIT,
        first_at=T0,
        last_at=T0,
        fired_at=T0,
        resolved_at=None,
        ok_streak=0,
        transitions=1,
        last_notified_at=T0,
        notify_count=1,
        acked_at=None,
        muted_until=None,
    )
    assert result.messages == (Message("fire", None),)
    assert result.events == ("fired",)


def test_new_condition_with_a_wait_opens_pending_and_says_nothing() -> None:
    result = step(None, met(severity=WARN, pending=300), T0)
    assert result.new_row
    assert result.refresh
    assert result.state == LifecycleState(state=PENDING, severity=WARN, first_at=T0, last_at=T0)
    assert result.messages == ()
    assert result.events == ("opened",)


def test_new_condition_of_a_silent_rule_fires_without_a_message() -> None:
    result = step(None, met(), T0, notify=False)
    assert result.state is not None
    assert result.state.state is FIRING
    assert result.state.notify_count == 0
    assert result.state.last_notified_at is None
    assert result.messages == ()
    assert result.events == ("fired",)


@pytest.mark.parametrize(
    "finding",
    [clear(), undecided(), frozen(), None],
    ids=["clear", "undecided", "suppressed", "absent"],
)
def test_nothing_to_continue_from_and_nothing_to_report_does_nothing(finding: Any) -> None:
    result = step(None, finding, T0)
    assert result == Step(None)


# ---------------------------------------------------------------------------
# pending -> firing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("elapsed", "wait", "fires"),
    [
        (0, 0, True),
        (1, 2, False),
        (299, 300, False),
        (300, 300, True),  # held "at least" the wait: >=
        (301, 300, True),
        (3600, 300, True),
    ],
)
def test_pending_promotes_when_the_wait_has_elapsed(elapsed: int, wait: int, fires: bool) -> None:
    now = T0 + elapsed
    result = step(pending(), met(severity=WARN, pending=wait), now)
    assert result.state is not None
    assert not result.new_row
    assert result.refresh
    if fires:
        assert result.state.state is FIRING
        assert result.state.fired_at == now
        assert result.state.transitions == 1
        assert result.state.first_at == T0
        assert result.state.notify_count == 1
        assert result.state.last_notified_at == now
        assert result.messages == (Message("fire"),)
        assert result.events == ("fired",)
    else:
        assert result.state.state is PENDING
        assert result.state.fired_at is None
        assert result.state.transitions == 0
        assert result.messages == ()
        assert result.events == ()
    assert result.state.last_at == now


def test_pending_follows_the_severity_of_the_finding() -> None:
    result = step(pending(severity=WARN), met(severity=CRIT, pending=300), T0 + 60)
    assert result.state is not None
    assert result.state.severity is CRIT
    assert result.state.state is PENDING
    assert result.messages == ()


def test_pending_promotion_of_a_silent_rule_is_silent() -> None:
    result = step(pending(), met(pending=0), T0 + 5, notify=False)
    assert result.state is not None
    assert result.state.state is FIRING
    assert result.state.notify_count == 0
    assert result.messages == ()


@pytest.mark.parametrize(
    "finding",
    [clear(), frozen(), None],
    ids=["clear", "suppressed", "absent"],
)
def test_pending_is_dropped_when_the_observation_window_breaks(finding: Any) -> None:
    result = step(pending(), finding, T0 + 30)
    assert result.delete
    assert result.state is None
    assert result.events == ("dropped",)
    assert result.messages == ()


def test_pending_is_kept_while_undecided() -> None:
    row = pending()
    assert step(row, undecided(), T0 + 30) == Step(row)


# ---------------------------------------------------------------------------
# firing, condition met: repeats
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("elapsed", "repeats"),
    [
        (0, False),
        (60, False),
        (REPEAT - 1, False),
        (REPEAT, True),  # "every 2 hours": exactly 2 h after the last message is due
        (REPEAT + 1, True),
        (5 * REPEAT, True),
    ],
)
def test_critical_unacknowledged_alert_repeats_every_two_hours(elapsed: int, repeats: bool) -> None:
    now = T0 + elapsed
    result = step(firing(), met(severity=CRIT), now)
    assert result.state is not None
    if repeats:
        assert result.messages == (Message("repeat", 1),)
        assert result.state.notify_count == 2
        assert result.state.last_notified_at == now
    else:
        assert result.messages == ()
        assert result.state.notify_count == 1
        assert result.state.last_notified_at == T0
    assert result.state.last_at == now
    assert result.state.state is FIRING
    assert result.events == ()


def test_repeat_numbers_count_up_and_the_timer_restarts_after_each_repeat() -> None:
    state = firing()
    sent: list[Message] = []
    for hours in (2, 3, 4, 6, 8):
        result = step(state, met(severity=CRIT), T0 + hours * HOUR)
        assert result.state is not None
        state = result.state
        sent.extend(result.messages)
    # repeats at 2 h, 4 h, 6 h, 8 h (3 h is too early: only 1 h after the 2 h repeat)
    assert sent == [
        Message("repeat", 1),
        Message("repeat", 2),
        Message("repeat", 3),
        Message("repeat", 4),
    ]
    assert state.notify_count == 5
    assert state.last_notified_at == T0 + 8 * HOUR


def test_repeat_is_measured_from_the_last_message_not_from_the_fire() -> None:
    state = firing(last_notified_at=T0 + 3000, notify_count=2)
    assert step(state, met(severity=CRIT), T0 + 3000 + REPEAT - 1).messages == ()
    result = step(state, met(severity=CRIT), T0 + 3000 + REPEAT)
    assert result.messages == (Message("repeat", 2),)


@pytest.mark.parametrize(
    ("changes", "notify", "repeats"),
    [
        ({}, True, True),
        ({"severity": WARN}, True, False),  # only criticals repeat
        ({"severity": AlertSeverity.INFO}, True, False),
        ({"acked_at": T0 + 10}, True, False),  # acknowledged
        ({"muted_until": T0 + REPEAT + 1}, True, False),  # muted
        ({"muted_until": T0 + REPEAT}, True, True),  # the mute ends exactly now
        ({"muted_until": T0 + REPEAT - 1}, True, True),
        ({}, False, False),  # a silent rule
    ],
)
def test_repeat_conditions(changes: dict[str, Any], notify: bool, repeats: bool) -> None:
    severity = changes.get("severity", CRIT)
    state = firing(**changes)
    result = step(state, met(severity=severity), T0 + REPEAT, notify=notify)
    assert bool(result.messages) is repeats
    assert result.state is not None
    assert result.state.muted_until is None or result.state.muted_until > T0 + REPEAT


def test_expired_mute_is_cleared_and_a_due_repeat_goes_out_at_once() -> None:
    state = firing(muted_until=T0 + 3 * HOUR)
    still_muted = step(state, met(severity=CRIT), T0 + 3 * HOUR - 1)
    assert still_muted.messages == ()
    assert still_muted.state is not None
    assert still_muted.state.muted_until == T0 + 3 * HOUR
    unmuted = step(state, met(severity=CRIT), T0 + 3 * HOUR)
    assert unmuted.messages == (Message("repeat", 1),)
    assert unmuted.state is not None
    assert unmuted.state.muted_until is None


def test_muted_fire_is_sent_once_the_mute_is_over() -> None:
    # A row that fired while muted: nothing was announced (notify_count 0).
    state = firing(notify_count=0, last_notified_at=None, muted_until=T0 + 600)
    during = step(state, met(severity=CRIT), T0 + 599)
    assert during.messages == ()
    assert during.state is not None
    assert (during.state.notify_count, during.state.last_notified_at) == (0, None)
    after = step(state, met(severity=CRIT), T0 + 600)
    assert after.messages == (Message("fire"),)
    assert after.state is not None
    assert (after.state.notify_count, after.state.last_notified_at) == (1, T0 + 600)
    assert after.state.muted_until is None


def test_met_resets_the_clear_streak() -> None:
    result = step(firing(ok_streak=1), met(severity=CRIT), T0 + 60)
    assert result.state is not None
    assert result.state.ok_streak == 0
    assert result.state.last_at == T0 + 60


def test_firing_refreshes_title_and_details() -> None:
    assert step(firing(), met(), T0 + 5).refresh is True


# ---------------------------------------------------------------------------
# severity escalation
# ---------------------------------------------------------------------------


def test_escalation_is_announced_at_once_and_cancels_the_ack() -> None:
    state = firing(severity=WARN, acked_at=T0 + 5, last_notified_at=T0)
    result = step(state, met(severity=CRIT), T0 + 60)
    assert result.state is not None
    assert result.state.severity is CRIT
    assert result.state.acked_at is None
    assert result.messages == (Message("repeat", 1),)
    assert result.state.notify_count == 2
    assert result.state.last_notified_at == T0 + 60
    assert result.events == ("escalated",)


def test_escalation_restarts_the_repeat_timer() -> None:
    state = firing(severity=WARN)
    escalated = step(state, met(severity=CRIT), T0 + 60)
    assert escalated.state is not None
    just_before = step(escalated.state, met(severity=CRIT), T0 + 60 + REPEAT - 1)
    assert just_before.messages == ()
    due = step(escalated.state, met(severity=CRIT), T0 + 60 + REPEAT)
    assert due.messages == (Message("repeat", 2),)


@pytest.mark.parametrize(
    ("old", "new", "escalates"),
    [
        (AlertSeverity.INFO, WARN, True),
        (AlertSeverity.INFO, CRIT, True),
        (WARN, CRIT, True),
        (WARN, WARN, False),
        (CRIT, CRIT, False),
        (CRIT, WARN, False),
        (CRIT, AlertSeverity.INFO, False),
        (WARN, AlertSeverity.INFO, False),
    ],
)
def test_escalation_means_a_higher_severity(
    old: AlertSeverity, new: AlertSeverity, escalates: bool
) -> None:
    # a cooldown after the last message, so that a fall in severity is not held (see below)
    result = step(firing(severity=old, acked_at=T0 + 1), met(severity=new), T0 + COOLDOWN)
    assert result.state is not None
    assert result.state.severity is new  # the row follows the finding
    assert ("escalated" in result.events) is escalates
    assert (result.state.acked_at is None) is escalates
    expected = (Message("repeat", 1),) if escalates else ()
    assert result.messages == expected


def test_de_escalation_is_silent_and_keeps_the_ack() -> None:
    state = firing(severity=CRIT, acked_at=T0 + 5)
    result = step(state, met(severity=WARN), T0 + COOLDOWN)
    assert result.state is not None
    assert result.state.severity is WARN
    assert result.state.acked_at == T0 + 5
    assert result.messages == ()
    assert result.events == ()


@pytest.mark.parametrize(
    ("elapsed", "held"),
    [(1, True), (COOLDOWN - 1, True), (COOLDOWN, False), (COOLDOWN + 1, False)],
)
def test_a_fall_in_severity_is_held_for_one_cooldown_after_the_last_message(
    elapsed: int, held: bool
) -> None:
    state = firing(severity=CRIT, last_notified_at=T0, acked_at=T0 + 5)
    result = step(state, met(severity=WARN), T0 + elapsed)
    assert result.state is not None
    assert result.state.severity is (CRIT if held else WARN)
    assert result.state.acked_at == T0 + 5
    assert result.state.last_at == T0 + elapsed  # everything else is refreshed
    assert result.messages == ()
    assert result.events == ()


def test_a_row_that_was_never_announced_follows_a_fall_in_severity_at_once() -> None:
    state = firing(severity=CRIT, notify_count=0, last_notified_at=None)
    result = step(state, met(severity=WARN), T0 + 60)
    assert result.state is not None
    assert result.state.severity is WARN


def test_the_hold_is_measured_from_the_latest_message_of_any_kind() -> None:
    state = firing(severity=CRIT, last_notified_at=T0 + 5000, notify_count=3)
    held = step(state, met(severity=WARN), T0 + 5000 + COOLDOWN - 1)
    assert held.state is not None
    assert held.state.severity is CRIT
    released = step(state, met(severity=WARN), T0 + 5000 + COOLDOWN)
    assert released.state is not None
    assert released.state.severity is WARN


def test_the_hold_never_outlasts_the_repeat_interval() -> None:
    # With a repeat interval shorter than the cooldown a held critical row would repeat on behalf
    # of a lower finding; the hold ends when the repeat becomes due instead.
    policy = LifecyclePolicy(repeat_interval_s=100, cooldown_s=1000)
    state = firing(severity=CRIT)
    held = step(state, met(severity=WARN), T0 + 99, policy)
    assert held.state is not None
    assert held.state.severity is CRIT
    released = step(state, met(severity=WARN), T0 + 100, policy)
    assert released.state is not None
    assert released.state.severity is WARN
    assert released.messages == ()


def test_a_value_hovering_around_a_threshold_is_announced_once_per_cooldown() -> None:
    state: LifecycleState | None = None
    sent: list[tuple[int, str]] = []
    # 59 s / 61 s every minute: warning, critical, warning, critical ...
    for minute in range(0, 35):
        now = T0 + minute * MIN
        severity = CRIT if minute % 2 else WARN
        result = step(state, met(severity=severity), now)
        assert result.state is not None
        state = result.state
        sent.extend((now - T0, m.kind) for m in result.messages)
    # the fire message of minute 0, one escalation at minute 1; the row is lowered at minute 32
    # (the first warning reading a cooldown after the message of minute 1) and the next upward
    # crossing, minute 33, is announced again
    assert sent == [(0, "fire"), (MIN, "repeat"), (33 * MIN, "repeat")]


def test_escalation_of_a_muted_or_silent_alert_still_updates_the_row() -> None:
    muted = step(firing(severity=WARN, muted_until=T0 + HOUR), met(severity=CRIT), T0 + 60)
    assert muted.state is not None
    assert (muted.state.severity, muted.state.acked_at) == (CRIT, None)
    assert muted.messages == ()
    assert muted.state.notify_count == 1
    silent = step(firing(severity=WARN), met(severity=CRIT), T0 + 60, notify=False)
    assert silent.messages == ()
    assert silent.state is not None
    assert silent.state.severity is CRIT


def test_escalation_of_an_alert_never_announced_sends_the_fire_message() -> None:
    state = firing(severity=WARN, notify_count=0, last_notified_at=None)
    result = step(state, met(severity=CRIT), T0 + 60)
    assert result.messages == (Message("fire"),)
    assert result.state is not None
    assert result.state.notify_count == 1


# ---------------------------------------------------------------------------
# firing, condition clear: resolution
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("checks", "after", "streak", "elapsed", "resolves"),
    [
        (2, 0, 0, 60, False),  # first clear check of two
        (2, 0, 1, 60, True),  # second consecutive clear check
        (2, 0, 2, 60, True),
        (1, 0, 0, 60, True),  # "any response" / "1 ok"
        (3, 0, 1, 60, False),
        (3, 0, 2, 60, True),
        (1, 120, 0, 119, False),  # "ready for 2 min": one second short
        (1, 120, 0, 120, True),  # exactly 2 min (>=)
        (1, 120, 0, 121, True),
        (2, 120, 1, 119, False),  # enough checks but not enough time
        (2, 120, 1, 120, True),
        (2, 120, 0, 600, False),  # enough time but not enough checks
        (1, 3600, 0, 3599, False),
        (1, 3600, 0, 3600, True),  # "1 h without repeats"
    ],
)
def test_clearing_needs_enough_checks_and_enough_time(
    checks: int, after: int, streak: int, elapsed: int, resolves: bool
) -> None:
    state = firing(ok_streak=streak)
    now = T0 + elapsed
    result = step(state, clear(clear_checks=checks, clear_after=after), now)
    assert result.state is not None
    assert not result.new_row
    assert not result.delete
    if resolves:
        assert result.state.state is RESOLVED
        assert result.state.resolved_at == now
        assert result.state.transitions == 2
        assert result.state.ok_streak == streak + 1
        assert result.events == ("resolved",)
    else:
        assert result.state.state is FIRING
        assert result.state.resolved_at is None
        assert result.state.transitions == 1
        assert result.state.ok_streak == streak + 1  # the check is counted regardless
        assert result.events == ()
    assert result.state.last_at == T0  # a clear check is not an observation of the problem


def test_clear_time_is_measured_from_the_last_time_the_condition_was_met() -> None:
    state = firing(last_at=T0 + 1000)
    early = step(state, clear(clear_checks=1, clear_after=120), T0 + 1119)
    assert early.state is not None
    assert early.state.state is FIRING
    on_time = step(state, clear(clear_checks=1, clear_after=120), T0 + 1120)
    assert on_time.state is not None
    assert on_time.state.state is RESOLVED


def test_a_clear_check_at_the_instant_of_the_last_observation_does_not_count() -> None:
    state = firing(last_at=T0 + 100, ok_streak=1)
    result = step(state, clear(clear_checks=1), T0 + 100)
    assert result == Step(state)


@pytest.mark.parametrize(
    ("transitions", "notified", "muted_until", "notify", "message"),
    [
        (1, 1, None, True, True),  # the normal case
        (1, 2, None, True, True),  # a repeat went out before: still the first resolution
        (1, 0, None, True, False),  # nobody was told it fired
        (3, 1, None, True, True),  # reopened after a silent resolution: the admin still waits
        (5, 2, None, True, True),
        (3, 0, None, True, False),
        (1, 1, T0 + 700, True, False),  # muted
        (1, 1, T0 + 600, True, True),  # the mute ended exactly now
        (1, 1, None, False, False),  # a silent rule
    ],
)
def test_resolve_message_conditions(
    transitions: int, notified: int, muted_until: int | None, notify: bool, message: bool
) -> None:
    state = firing(
        transitions=transitions,
        notify_count=notified,
        last_notified_at=T0 if notified else None,
        muted_until=muted_until,
    )
    now = T0 + 600
    result = step(state, clear(clear_checks=1), now, notify=notify)
    assert result.state is not None
    assert result.state.state is RESOLVED
    assert result.state.transitions == transitions + 1
    assert result.messages == ((Message("resolve"),) if message else ())
    assert result.events == ("resolved",)  # with a message or without
    expected_last = now if message else state.last_notified_at
    assert result.state.last_notified_at == expected_last


def test_acknowledgement_does_not_stop_the_resolve_message() -> None:
    result = step(firing(acked_at=T0 + 5), clear(clear_checks=1), T0 + 600)
    assert result.messages == (Message("resolve"),)
    assert result.state is not None
    assert result.state.acked_at == T0 + 5


def test_undecided_restarts_the_clear_streak_and_nothing_else() -> None:
    state = firing(ok_streak=1)
    result = step(state, undecided(), T0 + 60)
    assert result.state == replace(state, ok_streak=0)
    assert result.messages == ()
    assert result.events == ()
    untouched = firing(ok_streak=0)
    assert step(untouched, undecided(), T0 + 60) == Step(untouched)


def test_undecided_does_not_repeat_or_resolve() -> None:
    result = step(firing(), undecided(), T0 + 10 * HOUR)
    assert result.messages == ()
    assert result.state is not None
    assert result.state.state is FIRING


def test_suppressed_alert_is_frozen_even_when_a_repeat_is_due() -> None:
    state = firing(ok_streak=1, muted_until=T0 + 5)  # an expired mute is not even cleared
    result = step(state, frozen(), T0 + 10 * HOUR)
    assert result == Step(state)


def test_suppressed_finding_with_a_clear_verdict_is_frozen_too() -> None:
    state = firing()
    finding = clear(suppress=SuppressReason.MAINTENANCE)
    assert step(state, finding, T0 + HOUR) == Step(state)


def test_vanished_subject_is_retired_without_a_message() -> None:
    result = step(firing(), None, T0 + 90)
    assert result.state is not None
    assert result.state.state is RESOLVED
    assert result.state.resolved_at == T0 + 90
    assert result.state.transitions == 2
    assert result.messages == ()
    assert result.events == ("retired",)


def test_vanished_subject_of_a_resolved_row_changes_nothing() -> None:
    row = resolved()
    assert step(row, None, T0 + 700) == Step(row)


# ---------------------------------------------------------------------------
# cooldown and flapping
# ---------------------------------------------------------------------------


def row_resolved_at(row: LifecycleState) -> int:
    assert row.resolved_at is not None
    return row.resolved_at


@pytest.mark.parametrize(
    ("since_resolved", "held_back"),
    [
        (0, True),
        (1, True),
        (COOLDOWN - 1, True),
        (COOLDOWN, False),  # 30 minutes after: everything starts afresh
        (COOLDOWN + 1, False),
        (10 * COOLDOWN, False),
    ],
)
def test_cooldown_decides_between_a_held_back_fire_and_a_fresh_one(
    since_resolved: int, held_back: bool
) -> None:
    """The resolve message was sent, so its row is spent: the next incident is a new row."""
    row = resolved()
    now = row_resolved_at(row) + since_resolved
    result = step(row, met(severity=CRIT), now)
    assert result.new_row  # never the old row: its resolve message cannot be sent again
    assert result.refresh
    assert result.events == ("fired",)
    assert result.state is not None
    assert result.state.state is FIRING
    assert result.state.transitions == 1
    assert result.state.first_at == now
    assert result.state.fired_at == now
    assert result.state.acked_at is None
    if held_back:
        assert result.messages == ()
        assert result.state.notify_count == 0
        assert result.state.last_notified_at == row.last_notified_at  # carried over
    else:
        assert result.messages == (Message("fire"),)
        assert result.state.notify_count == 1
        assert result.state.last_notified_at == now


def test_cooldown_follows_the_policy() -> None:
    policy = LifecyclePolicy(cooldown_s=10)
    row = resolved()
    at = row_resolved_at(row)
    assert step(row, met(), at + 9, policy).messages == ()
    assert step(row, met(), at + 10, policy).messages == (Message("fire"),)


def test_held_back_fire_is_sent_a_cooldown_after_the_last_message() -> None:
    """Nobody is left believing "resolved": a persisting condition is announced after all."""
    row = resolved()
    anchor = row_resolved_at(row)  # the resolve message went out at this moment
    held = step(row, met(severity=CRIT), anchor + 60)
    assert held.state is not None
    assert held.messages == ()
    early = step(held.state, met(severity=CRIT), anchor + COOLDOWN - 1)
    assert early.messages == ()
    assert early.state is not None
    assert (early.state.notify_count, early.state.last_notified_at) == (0, anchor)
    due = step(early.state, met(severity=CRIT), anchor + COOLDOWN)
    assert due.messages == (Message("fire"),)
    assert due.state is not None
    assert (due.state.notify_count, due.state.last_notified_at) == (1, anchor + COOLDOWN)
    assert due.state.fired_at == anchor + 60  # the row has been firing since the incident returned
    assert due.events == ()
    # From here on it behaves like any other alert: repeats, then a resolve message.
    again = step(due.state, met(severity=CRIT), anchor + COOLDOWN + REPEAT)
    assert again.messages == (Message("repeat", 1),)
    final = step(again.state or due.state, clear(clear_checks=1), anchor + COOLDOWN + REPEAT + 90)
    assert final.messages == (Message("resolve"),)


def test_held_back_fire_follows_the_policy() -> None:
    policy = LifecyclePolicy(cooldown_s=100)
    row = resolved()
    anchor = row_resolved_at(row)
    held = step(row, met(), anchor + 5, policy)
    assert held.state is not None
    assert step(held.state, met(), anchor + 99, policy).messages == ()
    assert step(held.state, met(), anchor + 100, policy).messages == (Message("fire"),)


def test_a_blip_inside_the_cooldown_is_never_announced() -> None:
    row = resolved()
    anchor = row_resolved_at(row)
    held = step(row, met(), anchor + 60)
    assert held.state is not None
    gone = step(held.state, clear(clear_checks=1), anchor + 120)
    assert gone.state is not None
    assert gone.state.state is RESOLVED
    assert gone.messages == ()  # it never announced a fire, so there is nothing to retract
    assert gone.state.last_notified_at == anchor
    # and it is reused (its resolve message was not sent) if it comes back inside the cooldown
    back = step(gone.state, met(), anchor + 180)
    assert not back.new_row
    assert back.events == ("reopened",)
    assert back.messages == ()
    assert back.state is not None
    assert (back.state.transitions, back.state.notify_count) == (3, 0)
    # the held-back message is still due a cooldown after the last message about the subject
    assert step(back.state, met(), anchor + COOLDOWN).messages == (Message("fire"),)


def test_held_back_row_announces_an_escalation_at_once() -> None:
    row = resolved(severity=WARN)
    held = step(row, met(severity=WARN), row_resolved_at(row) + 60)
    assert held.state is not None
    assert held.messages == ()
    result = step(held.state, met(severity=CRIT), row_resolved_at(row) + 120)
    assert result.messages == (Message("fire"),)  # news: not held back
    assert result.events == ("escalated",)
    assert result.state is not None
    assert result.state.severity is CRIT


@pytest.mark.parametrize(
    ("old", "new", "news"),
    [
        (WARN, CRIT, True),
        (AlertSeverity.INFO, WARN, True),
        (CRIT, CRIT, False),
        (CRIT, WARN, False),
        (WARN, WARN, False),
    ],
)
def test_only_a_higher_severity_than_the_resolved_row_is_not_held_back(
    old: AlertSeverity, new: AlertSeverity, news: bool
) -> None:
    row = resolved(severity=old)
    result = step(row, met(severity=new), row_resolved_at(row) + 60)
    assert result.new_row
    assert result.state is not None
    assert result.state.severity is new
    assert bool(result.messages) is news
    assert result.state.notify_count == int(news)
    assert result.state.last_notified_at == (
        row_resolved_at(row) + 60 if news else row.last_notified_at
    )


def test_a_new_row_inside_the_cooldown_of_a_silent_rule_is_silent() -> None:
    result = step(resolved(), met(), row_resolved_at(resolved()) + 60, notify=False)
    assert result.new_row
    assert result.messages == ()
    assert result.state is not None
    assert result.state.notify_count == 0


@pytest.mark.parametrize("base", ["announced", "silent"])
def test_a_finding_with_a_wait_gets_a_new_pending_row_inside_the_cooldown(base: str) -> None:
    """ "Not ready for more than 5 minutes" is judged again after a recovery."""
    row = resolved() if base == "announced" else silently_resolved()
    anchor = row_resolved_at(row)
    result = step(row, met(severity=CRIT, pending=300), anchor + 60)
    assert result.new_row
    assert result.events == ("opened",)
    assert result.messages == ()
    assert result.state is not None
    assert result.state.state is PENDING
    assert result.state.first_at == anchor + 60
    assert result.state.transitions == 0
    assert result.state.last_notified_at == row.last_notified_at
    # a blip shorter than the wait leaves the old resolved row alone and drops the pending one
    assert step(result.state, clear(pending=300), anchor + 120).delete
    # promoted after the wait: the fire message is held back until a cooldown has passed since
    # the last message about the subject, then sent
    promoted = step(result.state, met(severity=CRIT, pending=300), anchor + 60 + 300)
    assert promoted.events == ("fired",)
    assert promoted.messages == ()
    assert promoted.state is not None
    assert promoted.state.state is FIRING
    assert promoted.state.fired_at == anchor + 60 + 300
    last = row.last_notified_at
    assert last is not None
    assert step(promoted.state, met(severity=CRIT), last + COOLDOWN - 1).messages == ()
    assert step(promoted.state, met(severity=CRIT), last + COOLDOWN).messages == (Message("fire"),)


def test_a_wait_that_ends_after_the_cooldown_is_announced_in_any_case() -> None:
    row = resolved()
    anchor = row_resolved_at(row)
    opened = step(row, met(severity=CRIT, pending=2 * COOLDOWN), anchor + 60)
    assert opened.state is not None
    promoted = step(
        opened.state, met(severity=CRIT, pending=2 * COOLDOWN), anchor + 60 + 2 * COOLDOWN
    )
    assert promoted.messages == (Message("fire"),)


def test_reopen_of_a_silently_resolved_row_keeps_the_row_the_ack_and_the_mute() -> None:
    row = silently_resolved(acked_at=T0 + 5, muted_until=T0 + 10_000)
    result = step(row, met(severity=CRIT), row_resolved_at(row) + 60)
    assert not result.new_row
    assert result.events == ("reopened",)
    assert result.messages == ()
    assert result.state is not None
    assert result.state.state is FIRING
    assert (result.state.acked_at, result.state.muted_until) == (T0 + 5, T0 + 10_000)
    assert result.state.transitions == 3
    assert result.state.resolved_at is None
    assert result.state.ok_streak == 0
    assert result.state.first_at == T0
    assert result.state.fired_at == T0
    assert result.state.last_at == row_resolved_at(row) + 60
    assert result.state.notify_count == 1
    assert result.state.last_notified_at == T0


@pytest.mark.parametrize(
    ("since_resolved", "reuses"),
    [(0, True), (COOLDOWN - 1, True), (COOLDOWN, False), (COOLDOWN + 1, False)],
)
def test_a_silently_resolved_row_is_reused_only_inside_the_cooldown(
    since_resolved: int, reuses: bool
) -> None:
    row = silently_resolved()
    result = step(row, met(severity=CRIT), row_resolved_at(row) + since_resolved)
    assert (not result.new_row) is reuses
    assert result.events == (("reopened",) if reuses else ("fired",))


def test_reopen_with_a_higher_severity_is_announced_and_cancels_the_ack() -> None:
    row = silently_resolved(severity=WARN, acked_at=T0 + 5)
    result = step(row, met(severity=CRIT), row_resolved_at(row) + 60)
    assert result.state is not None
    assert result.state.severity is CRIT
    assert result.state.acked_at is None
    assert result.messages == (Message("repeat", 1),)
    assert result.events == ("reopened",)


def test_reopen_with_the_same_or_a_lower_severity_is_silent() -> None:
    for severity in (CRIT, WARN):
        row = silently_resolved(severity=CRIT)
        result = step(row, met(severity=severity), row_resolved_at(row) + 60)
        assert result.messages == ()
        assert result.state is not None
        assert result.state.severity is severity


def test_reopen_of_a_row_that_was_never_announced_sends_the_fire_message() -> None:
    row = resolved(notify_count=0, last_notified_at=None)
    result = step(row, met(), row_resolved_at(row) + 60)
    assert not result.new_row
    assert result.messages == (Message("fire"),)
    assert result.state is not None
    assert result.state.notify_count == 1


def test_reopen_of_a_silent_rule_is_silent() -> None:
    row = resolved(notify_count=0, last_notified_at=None)
    result = step(row, met(), row_resolved_at(row) + 60, notify=False)
    assert result.messages == ()


def test_reopen_while_muted_is_silent() -> None:
    row = resolved(notify_count=0, last_notified_at=None, muted_until=T0 + 10_000)
    result = step(row, met(), row_resolved_at(row) + 60)
    assert result.messages == ()
    assert result.state is not None
    assert result.state.notify_count == 0


def test_the_second_resolution_of_a_reused_row_is_announced() -> None:
    """The first resolution was silent (muted), so the admin still believes "firing"."""
    row = silently_resolved()
    reopened = step(row, met(severity=CRIT), row_resolved_at(row) + 60)
    assert reopened.state is not None
    second = step(reopened.state, clear(clear_checks=1), row_resolved_at(row) + 200)
    assert second.state is not None
    assert second.state.state is RESOLVED
    assert second.state.transitions == 4
    assert second.messages == (Message("resolve"),)
    # ... and once that went out, the row is spent: the next incident is a new row
    third = step(second.state, met(severity=CRIT), row_resolved_at(row) + 260)
    assert third.new_row
    assert third.messages == ()  # held back


@pytest.mark.parametrize(
    ("last_notified", "announced"),
    [
        (T0, False),  # the last message predates the resolution
        (T0 + 599, False),
        (T0 + 600, True),  # stamped with the resolution time: the resolve message
        (T0 + 601, True),
        (None, False),
    ],
)
def test_a_resolve_message_is_recognised_by_its_time_stamp(
    last_notified: int | None, announced: bool
) -> None:
    row = resolved(last_notified_at=last_notified)
    result = step(row, met(), row_resolved_at(row) + 60)
    assert result.new_row is announced
    assert result.events == (("fired",) if announced else ("reopened",))


@pytest.mark.parametrize(
    "finding",
    [clear(), undecided(), frozen(), None],
    ids=["clear", "undecided", "suppressed", "absent"],
)
def test_resolved_row_is_left_alone_unless_the_condition_returns(finding: Any) -> None:
    row = resolved()
    assert step(row, finding, row_resolved_at(row) + 60) == Step(row)


def test_resolved_row_without_resolved_at_counts_from_last_at() -> None:
    row = resolved(resolved_at=None, last_at=T0 + 100)
    assert not step(row, met(), T0 + 100 + COOLDOWN - 1).new_row
    assert step(row, met(), T0 + 100 + COOLDOWN).new_row


# ---------------------------------------------------------------------------
# time moving backwards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "finding",
    [met(), clear(), undecided()],
    ids=["met", "clear", "undecided"],
)
def test_an_evaluation_from_the_past_is_ignored(finding: Any) -> None:
    state = firing(last_at=T0 + 100, ok_streak=1, muted_until=T0 + 50)
    assert step(state, finding, T0 + 99) == Step(state)


def test_an_evaluation_at_the_same_instant_is_processed() -> None:
    state = firing(last_at=T0 + 100)
    result = step(state, met(severity=CRIT), T0 + 100)
    assert result.state == state  # a repeat of the same observation changes nothing
    assert result.messages == ()


def test_pending_from_the_past_is_ignored_too() -> None:
    row = pending(last_at=T0 + 100)
    assert step(row, met(pending=300), T0 + 50) == Step(row)


# ---------------------------------------------------------------------------
# policy
# ---------------------------------------------------------------------------


def test_default_policy_is_the_design_numbers() -> None:
    assert LifecyclePolicy(repeat_interval_s=2 * HOUR, cooldown_s=30 * MIN) == DEFAULT_POLICY


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "60"])
def test_policy_rejects_bad_values(bad: Any) -> None:
    with pytest.raises(ValueError, match="positive integer"):
        LifecyclePolicy(repeat_interval_s=bad)
    with pytest.raises(ValueError, match="positive integer"):
        LifecyclePolicy(cooldown_s=bad)


def test_repeat_interval_follows_the_policy() -> None:
    policy = LifecyclePolicy(repeat_interval_s=100)
    assert step(firing(), met(), T0 + 99, policy).messages == ()
    assert step(firing(), met(), T0 + 100, policy).messages == (Message("repeat", 1),)


# ---------------------------------------------------------------------------
# simulations
# ---------------------------------------------------------------------------

_KINDS = ["met", "met", "met", "clear", "clear", "undecided", "frozen", "absent", "ack", "mute"]

_event = st.tuples(
    st.integers(0, 4000),  # seconds since the previous event
    st.sampled_from(_KINDS),
    st.sampled_from([WARN, CRIT]),
    st.sampled_from([0, 0, 120, 600]),  # pending_for_s
    st.sampled_from([1, 2, 3]),  # clear_checks
    st.sampled_from([0, 0, 120, 3600]),  # clear_after_s
)


class Sim:
    """Mimics the persistence layer around :func:`step` for one ``(rule, subject)``.

    It hands ``step`` the open row, or the latest resolved row inside the cooldown, exactly as
    ``AlertManager`` does, and checks the invariants after every evaluation.
    """

    def __init__(self, policy: LifecyclePolicy, *, notify: bool) -> None:
        self.policy = policy
        self.notify = notify
        self.now = T0
        self.rows: list[tuple[int, LifecycleState]] = []
        self.serial = 0
        self.fires: dict[int, list[int]] = {}
        self.resolves: dict[int, list[int]] = {}
        self.repeats: dict[int, list[int]] = {}
        self.fire_times: list[int] = []

    def continuation(self) -> tuple[int, LifecycleState] | None:
        if not self.rows:
            return None
        row_id, state = self.rows[-1]
        if state.state is RESOLVED:
            assert state.resolved_at is not None
            if self.now - state.resolved_at >= self.policy.cooldown_s:
                return None
        return row_id, state

    def feed(self, event: tuple[int, str, AlertSeverity, int, int, int]) -> None:
        dt, kind, severity, wait, checks, after = event
        self.now += dt
        current = self.continuation()
        if kind in {"ack", "mute"}:
            self.admin(current, kind)
            return
        finding = None
        if kind != "absent":
            finding = make_finding_for(kind, severity, wait, checks, after)
        before = None if current is None else current[1]
        result = step(before, finding, self.now, self.policy, notify=self.notify)
        self.apply(current, result)
        self.check(before, finding, result)

    def admin(self, current: tuple[int, LifecycleState] | None, kind: str) -> None:
        if current is None or current[1].state is RESOLVED:
            return
        row_id, state = current
        if kind == "ack":
            state = replace(state, acked_at=state.acked_at or self.now)
        else:
            state = replace(state, muted_until=self.now + 3600)
        self.rows[-1] = (row_id, state)

    def apply(self, current: tuple[int, LifecycleState] | None, result: Step) -> None:
        if result.delete:
            assert current is not None
            self.rows.pop()
            return
        if result.new_row:
            assert result.state is not None
            self.serial += 1
            self.rows.append((self.serial, result.state))
            return
        if result.state is not None:
            assert current is not None
            self.rows[-1] = (current[0], result.state)

    def anchor(self, before: LifecycleState | None) -> int | None:
        """The time of the last message about the subject, as the new row inherits it."""
        if before is None:
            return None
        if before.state is RESOLVED:
            assert before.resolved_at is not None
            if self.now - before.resolved_at >= self.policy.cooldown_s:
                return None
        return before.last_notified_at

    def check_belief(self, finding: Any, result: Step) -> None:
        """Nobody is left believing "resolved" or "fine" about a firing alert (see _met)."""
        if finding is None or finding.suppress is not None or not finding.condition_met:
            return
        if not self.notify or result.state is None or result.delete:
            return
        state = result.state
        muted = state.muted_until is not None and state.muted_until > self.now
        if state.state is not FIRING or muted:
            return
        assert state.notify_count >= 1 or (
            state.last_notified_at is not None
            and self.now - state.last_notified_at < self.policy.cooldown_s
        ), "a firing, unmuted alert is neither announced nor waiting for its turn"

    def check(self, before: LifecycleState | None, finding: Any, result: Step) -> None:
        row_id = self.rows[-1][0] if self.rows and not result.delete else None
        # state-shape invariants
        for _, state in self.rows:
            if state.state is PENDING:
                assert state.fired_at is None
                assert state.resolved_at is None
                assert state.transitions == 0
            elif state.state is FIRING:
                assert state.fired_at is not None
                assert state.resolved_at is None
                assert state.transitions >= 1
                assert state.transitions % 2 == 1
            else:
                assert state.resolved_at is not None
                assert state.transitions >= 2
                assert state.transitions % 2 == 0
        assert sum(1 for _, s in self.rows if s.state is not RESOLVED) <= 1
        if before is not None and not result.new_row and result.state is not None:
            assert result.state.transitions - before.transitions in (0, 1)
            assert result.state.notify_count >= before.notify_count
            assert result.state.first_at == before.first_at
            if before.state is RESOLVED and result.state.state is not RESOLVED:
                # a row is reopened only if its resolve message was never sent
                assert before.resolved_at is not None
                assert (
                    before.last_notified_at is None or before.last_notified_at < before.resolved_at
                )
        self.check_belief(finding, result)
        # messages
        if result.delete:
            assert before is not None
            assert before.state is PENDING
            assert result.messages == ()
        if not result.messages:
            return
        assert self.notify
        assert row_id is not None
        muted = (
            before is not None and before.muted_until is not None and before.muted_until > self.now
        )
        assert not muted
        assert finding is not None
        assert finding.suppress is None
        for message in result.messages:
            if message.kind == "fire":
                self.fires.setdefault(row_id, []).append(self.now)
                self.fire_times.append(self.now)
                assert len(self.fires[row_id]) == 1, "a row announces its firing once"
                # at least a cooldown after the last message about the subject, unless it is news
                anchor = self.anchor(before)
                news = before is not None and severity_rank(finding.severity) > severity_rank(
                    before.severity
                )
                assert anchor is None or self.now - anchor >= self.policy.cooldown_s or news, (
                    "a fire message came too soon after the last message"
                )
            elif message.kind == "resolve":
                assert not finding.condition_met
                assert not finding.undecided
                self.resolves.setdefault(row_id, []).append(self.now)
                assert len(self.resolves[row_id]) == 1, "a row announces its resolution once"
                assert row_id in self.fires, "a resolve message needs a fire message"
            else:
                assert row_id in self.fires, "a repeat needs a fire message"
                numbers = self.repeats.setdefault(row_id, [])
                assert message.repeat_no == len(numbers) + 1, "repeat numbers count 1, 2, 3, ..."
                numbers.append(message.repeat_no)
                assert finding.condition_met
                escalated = before is not None and severity_rank(finding.severity) > severity_rank(
                    before.severity
                )
                if not escalated:
                    assert before is not None
                    assert before.acked_at is None
                    assert finding.severity is CRIT
                    assert before.last_notified_at is not None
                    assert self.now - before.last_notified_at >= self.policy.repeat_interval_s


def make_finding_for(kind: str, severity: AlertSeverity, wait: int, checks: int, after: int) -> Any:
    if kind == "met":
        return met(severity=severity, pending=wait, clear_checks=checks, clear_after=after)
    if kind == "clear":
        return clear(severity=severity, pending=wait, clear_checks=checks, clear_after=after)
    if kind == "undecided":
        return undecided(severity=severity, pending=wait, clear_checks=checks, clear_after=after)
    return met(
        severity=severity,
        pending=wait,
        clear_checks=checks,
        clear_after=after,
        suppress=SuppressReason.PAUSED,
    )


@PROP
@given(st.lists(_event, max_size=60), st.booleans())
def test_simulation_keeps_the_invariants(
    events: list[tuple[int, str, AlertSeverity, int, int, int]], notify: bool
) -> None:
    sim = Sim(DEFAULT_POLICY, notify=notify)
    for event in events:
        sim.feed(event)


@PROP
@given(
    st.lists(_event, max_size=60),
    st.integers(1, 5000),
    st.integers(1, 5000),
)
def test_simulation_holds_for_other_policies(
    events: list[tuple[int, str, AlertSeverity, int, int, int]], repeat: int, cooldown: int
) -> None:
    policy = LifecyclePolicy(repeat_interval_s=repeat, cooldown_s=cooldown)
    sim = Sim(policy, notify=True)
    for event in events:
        sim.feed(event)


@PROP
@given(
    st.lists(_event, min_size=1, max_size=40),
    st.sampled_from([WARN, CRIT]),
    st.sampled_from([0, 300]),
)
def test_repeating_a_met_evaluation_changes_nothing(
    events: list[tuple[int, str, AlertSeverity, int, int, int]], severity: AlertSeverity, wait: int
) -> None:
    sim = Sim(DEFAULT_POLICY, notify=True)
    for event in events:
        sim.feed(event)
    finding = met(severity=severity, pending=wait)
    current = sim.continuation()
    before = None if current is None else current[1]
    first = step(before, finding, sim.now)
    sim.apply(current, first)
    again_current = sim.continuation()
    assert again_current is not None
    second = step(again_current[1], finding, sim.now)
    assert second.state == again_current[1]
    assert second.messages == ()
    assert second.events == ()
    assert not second.delete
    assert not second.new_row


@PROP
@given(st.lists(_event, max_size=60))
def test_a_row_that_never_fires_never_sends_anything(
    events: list[tuple[int, str, AlertSeverity, int, int, int]],
) -> None:
    # With a wait longer than the whole history nothing can ever fire.
    sim = Sim(DEFAULT_POLICY, notify=True)
    for dt, kind, severity, _wait, checks, after in events:
        sim.feed((dt, kind, severity, 10**9, checks, after))
    assert not sim.fires
    assert not sim.resolves
    assert not sim.repeats
    assert all(state.state is not FIRING for _, state in sim.rows)
