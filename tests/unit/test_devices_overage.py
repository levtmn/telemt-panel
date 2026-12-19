"""Overage episodes (design 6.3.6): the pure state machine and its use with the tracker."""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from mtpanel.domain.devices import (
    CloseReason,
    DeviceTracker,
    NodeTick,
    OverageClosed,
    OverageEscalated,
    OverageEvent,
    OverageOpened,
    OverageOutcome,
    OverageState,
    TickResult,
    UserTick,
    devover_dedup_key,
    step_overage,
    step_overages,
)

T0 = 1_790_000_040
P = 60
HOUR = 3600


def state(
    *,
    started: int = T0,
    allowed: int = 2,
    max_sustained: int = 3,
    alerted: int | None = None,
    below: int | None = None,
) -> OverageState:
    return OverageState(
        started_at=started,
        allowed=allowed,
        max_sustained=max_sustained,
        alerted_max=max_sustained if alerted is None else alerted,
        below_since=below,
    )


def step(
    st: OverageState | None,
    t: int,
    s: int | None,
    allowed: int | None = 2,
    *,
    partial: bool = False,
    hold: int = HOUR,
    user: int = 7,
) -> OverageOutcome:
    return step_overage(
        st, user_id=user, t=t, sustained=s, partial=partial, allowed=allowed, close_after_s=hold
    )


# --- opening ----------------------------------------------------------------------------------


def test_over_the_limit_opens_an_episode() -> None:
    out = step(None, T0, 3)
    assert out.state == state(started=T0, allowed=2, max_sustained=3, alerted=3, below=None)
    assert out.events == (OverageOpened(user_id=7, t=T0, allowed=2, sustained=3),)


@pytest.mark.parametrize(
    ("s", "allowed", "opens"),
    [
        (3, 2, True),  # one above
        (2, 2, False),  # exactly at the limit: no flag
        (1, 2, False),
        (0, 2, False),
        (50, None, False),  # no limit never opens
        (None, 2, False),  # S not defined yet
        (1, 0, True),  # an allowance of zero devices
        (0, 0, False),
        (5, 4, True),
    ],
)
def test_opening_table(s: int | None, allowed: int | None, opens: bool) -> None:
    out = step(None, T0, s, allowed)
    assert (out.state is not None) == opens
    assert bool(out.events) == opens


def test_a_lower_bound_above_the_limit_still_opens() -> None:
    # S_partial <= S_true: if even the lower bound is over, the truth is over.
    out = step(None, T0, 3, partial=True)
    assert isinstance(out.events[0], OverageOpened)


# --- escalation -------------------------------------------------------------------------------


def run_sequence(
    values: list[int | None], allowed: int | None = 2, hold: int = HOUR
) -> tuple[OverageState | None, list[OverageEvent]]:
    st: OverageState | None = None
    events: list[OverageEvent] = []
    for i, s in enumerate(values):
        out = step(st, T0 + i * P, s, allowed, hold=hold)
        st = out.state
        events.extend(out.events)
    return st, events


def test_escalation_fires_only_on_growth_above_the_announced_maximum() -> None:
    st, events = run_sequence([3, 3, 4, 4, 3, 4, 3, 5, 5, 6])
    assert [type(e).__name__ for e in events] == [
        "OverageOpened",
        "OverageEscalated",
        "OverageEscalated",
        "OverageEscalated",
    ]
    assert [e.sustained for e in events if isinstance(e, OverageEscalated | OverageOpened)] == [
        3,
        4,
        5,
        6,
    ]
    escalations = [e for e in events if isinstance(e, OverageEscalated)]
    assert [e.previous_max for e in escalations] == [3, 4, 5]
    assert st is not None
    assert (st.max_sustained, st.alerted_max) == (6, 6)


def test_the_maximum_survives_a_fall_that_stays_over_the_limit() -> None:
    st, events = run_sequence([3, 5, 4, 3])
    assert st is not None
    assert (st.max_sustained, st.alerted_max) == (5, 5)
    assert len(events) == 2  # opened at 3, escalated to 5; the fall is silent


def test_a_dip_and_return_to_the_old_maximum_does_not_escalate_again() -> None:
    _, events = run_sequence([4, 3, 4, 3, 4])
    assert len(events) == 1


def test_escalation_events_carry_the_allowance_and_time() -> None:
    st = state(max_sustained=3)
    out = step(st, T0 + 300, 4)
    assert out.events == (
        OverageEscalated(user_id=7, t=T0 + 300, allowed=2, sustained=4, previous_max=3),
    )


def test_max_sustained_tracks_even_below_the_announced_value() -> None:
    st = state(max_sustained=3, alerted=5)  # a caller that suppressed notifications
    out = step(st, T0, 4)
    assert out.events == ()  # 4 is not above the announced 5
    assert out.state is not None
    assert (out.state.max_sustained, out.state.alerted_max) == (4, 5)


def test_going_over_resets_the_below_streak() -> None:
    st = state(below=T0 - 600)
    out = step(st, T0, 3)
    assert out.state is not None
    assert out.state.below_since is None


# --- closing after the hold -------------------------------------------------------------------


def test_close_needs_the_full_hold_exactly() -> None:
    hold = 600
    st: OverageState | None = state(started=T0)
    first_below = T0 + P
    out = step(st, first_below, 2, hold=hold)
    st = out.state
    assert st is not None  # the streak starts here
    assert st.below_since == first_below
    for i in range(1, 10):  # until 9 minutes of streak
        out = step(st, first_below + i * P, 2, hold=hold)
        st = out.state
        assert st is not None, i
        assert out.events == ()
        assert st.below_since == first_below
    out = step(st, first_below + hold - 1, 1, hold=hold)  # one second short
    assert out.state is not None
    assert out.events == ()
    out = step(st, first_below + hold, 1, hold=hold)  # exactly the hold
    assert out.state is None
    assert out.events == (
        OverageClosed(
            user_id=7,
            t=first_below + hold,
            reason=CloseReason.BELOW_HOLD,
            allowed=2,
            max_sustained=3,
            below_since=first_below,
        ),
    )


def test_the_default_hold_is_sixty_minutes_of_ticks() -> None:
    st: OverageState | None = state()
    closed_at = None
    for i in range(1, 80):
        out = step(st, T0 + i * P, 1)
        st = out.state
        if st is None:
            closed_at = i
            break
    assert closed_at == 1 + 60  # first below tick at i=1, closes 3600 s later


def test_hold_of_zero_closes_on_the_first_valid_tick_below() -> None:
    out = step(state(), T0, 2, hold=0)
    assert out.state is None
    assert isinstance(out.events[0], OverageClosed)


def test_rising_over_the_limit_in_the_middle_restarts_the_streak() -> None:
    hold = 600
    st: OverageState | None = state()
    for i in range(1, 6):  # 5 below ticks
        st = step(st, T0 + i * P, 2, hold=hold).state
    assert st is not None
    assert st.below_since == T0 + P
    st = step(st, T0 + 6 * P, 3, hold=hold).state  # over again
    assert st is not None
    assert st.below_since is None
    st = step(st, T0 + 7 * P, 2, hold=hold).state  # a new streak begins
    assert st is not None
    assert st.below_since == T0 + 7 * P
    # 10 minutes after the *new* start, not the old one
    assert step(st, T0 + 7 * P + hold - P, 2, hold=hold).state is not None
    assert step(st, T0 + 7 * P + hold, 2, hold=hold).state is None


def test_closed_event_keeps_the_maximum_and_streak_start() -> None:
    st = state(max_sustained=5, alerted=5, below=T0)
    out = step(st, T0 + HOUR, 1)
    assert out.events == (OverageClosed(7, T0 + HOUR, CloseReason.BELOW_HOLD, 2, 5, T0),)


def test_a_closed_episode_can_open_again() -> None:
    closed = step(state(below=T0), T0 + HOUR, 1)
    assert closed.state is None
    again = step(closed.state, T0 + HOUR + P, 3)
    assert isinstance(again.events[0], OverageOpened)
    assert again.state is not None
    assert again.state.started_at == T0 + HOUR + P


# --- ticks that cannot be trusted -------------------------------------------------------------


def test_inexact_ticks_neither_start_nor_clear_nor_close() -> None:
    hold = 600
    # no streak yet: an inexact tick below the limit does not start one
    out = step(state(), T0, 2, partial=True, hold=hold)
    assert out.state == state()
    # a running streak is kept as it is, even long past the hold
    running = state(below=T0)
    out = step(running, T0 + 100 * hold, 2, partial=True, hold=hold)
    assert out.state == running
    assert out.events == ()


def test_the_first_exact_tick_after_untrusted_ones_decides() -> None:
    hold = 600
    running = state(below=T0)
    assert (
        step(running, T0 + 10 * hold, 2, partial=False, hold=hold).state is None
    )  # held long enough
    fresh = state()
    out = step(fresh, T0 + 10 * hold, 2, partial=False, hold=hold)
    assert out.state is not None
    assert out.state.below_since == T0 + 10 * hold


def test_an_undefined_s_changes_nothing() -> None:
    running = state(below=T0)
    out = step(running, T0 + 100 * HOUR, None, partial=True)
    assert out == OverageOutcome(running, ())
    out = step(running, T0 + 100 * HOUR, None, partial=False)  # a clean tick but S is undefined
    assert out == OverageOutcome(running, ())


def test_a_lower_bound_over_the_limit_still_escalates_and_resets() -> None:
    running = state(max_sustained=3, below=T0)
    out = step(running, T0 + P, 4, partial=True)
    assert isinstance(out.events[0], OverageEscalated)
    assert out.state is not None
    assert out.state.below_since is None


# --- the allowance changes --------------------------------------------------------------------


def test_allowance_raised_to_at_least_s_closes_at_once() -> None:
    out = step(state(allowed=2, max_sustained=3), T0, 3, allowed=3)
    assert out.state is None
    assert out.events == (OverageClosed(7, T0, CloseReason.ALLOWANCE_RAISED, 3, 3, None),)


def test_allowance_raised_above_s_closes_at_once() -> None:
    out = step(state(allowed=2, max_sustained=4), T0, 3, allowed=5)
    assert out.state is None
    assert isinstance(out.events[0], OverageClosed)
    assert out.events[0].reason is CloseReason.ALLOWANCE_RAISED
    assert out.events[0].max_sustained == 4


def test_allowance_raised_but_still_below_s_keeps_the_episode_open() -> None:
    out = step(state(allowed=2, max_sustained=4), T0, 4, allowed=3)
    assert out.events == ()
    assert out.state == state(allowed=3, max_sustained=4)


def test_allowance_raised_and_s_higher_escalates_against_the_new_allowance() -> None:
    out = step(state(allowed=2, max_sustained=3), T0, 5, allowed=4)
    assert out.state is not None
    assert out.state.allowed == 4
    assert out.events == (OverageEscalated(7, T0, 4, 5, 3),)


def test_allowance_lifted_closes_without_needing_s() -> None:
    for s, partial in [(None, True), (9, False), (0, False), (9, True)]:
        out = step(state(allowed=2, max_sustained=6), T0, s, allowed=None, partial=partial)
        assert out.state is None, (s, partial)
        assert out.events == (OverageClosed(7, T0, CloseReason.ALLOWANCE_RAISED, None, 6, None),)


def test_allowance_raised_on_an_undecidable_tick_is_kept_until_a_tick_can_decide() -> None:
    for s, partial in [(None, True), (None, False), (3, True)]:
        before = state(allowed=2, max_sustained=3)
        out = step(before, T0, s, allowed=3, partial=partial)
        assert out.state == before, (s, partial)  # nothing decided, the old allowance is kept
        assert out.events == ()
        # the first tick that can decide closes at once; it is not the ordinary 60-minute hold
        assert out.state is not None
        later = step(out.state, T0 + P, 3, allowed=3)
        assert later.state is None, (s, partial)
        assert later.events == (OverageClosed(7, T0 + P, CloseReason.ALLOWANCE_RAISED, 3, 3, None),)


def test_allowance_raised_with_an_old_streak_closes_at_once() -> None:
    out = step(state(allowed=2, below=T0), T0 + 5 * P, 3, allowed=3)
    assert out.state is None
    assert out.events[0] == OverageClosed(7, T0 + 5 * P, CloseReason.ALLOWANCE_RAISED, 3, 3, None)


def test_allowance_lowered_keeps_the_episode_and_follows_the_new_value() -> None:
    out = step(state(allowed=3, max_sustained=4), T0, 4, allowed=2)
    assert out.state == state(allowed=2, max_sustained=4)
    assert out.events == ()


def test_allowance_lowered_with_s_now_below_it_starts_the_hold_not_an_immediate_close() -> None:
    out = step(state(allowed=3, max_sustained=4), T0, 2, allowed=2)
    assert out.events == ()
    assert out.state == state(allowed=2, max_sustained=4, below=T0)


def test_allowance_unchanged_equal_s_is_not_a_raise() -> None:
    # same allowance, S at the limit: this is the ordinary hold, not an immediate close
    out = step(state(allowed=2), T0, 2, allowed=2)
    assert out.state is not None
    assert out.state.below_since == T0


def test_lowering_the_allowance_below_s_opens_an_episode_when_none_is_open() -> None:
    assert step(None, T0, 3, allowed=3).state is None
    assert step(None, T0, 3, allowed=2).state is not None


# --- step_overages ----------------------------------------------------------------------------


def make_tick(
    users: Mapping[int, tuple[int, int | None, bool]],
    *,
    t: int = T0,
    warm: bool = True,
    window_partial: bool = False,
    partial: bool = False,
) -> TickResult:
    """A hand-made tick; ``users`` maps id to ``(c, s, s_exact)`` for the online users."""
    return TickResult(
        t=t,
        partial=partial,
        window_partial=window_partial,
        warm=warm,
        ticks_in_window=11 if warm else 3,
        restarted=False,
        ok_nodes=frozenset({1}),
        failed_nodes=frozenset(),
        users={
            uid: UserTick(
                user_id=uid,
                c=c,
                s=s,
                s_exact=exact,
                partial=partial,
                keys={f"k{i}": (1,) for i in range(c)},
                per_node={1: c},
                window_counts={f"k{i}": 11 for i in range(c)},
            )
            for uid, (c, s, exact) in users.items()
        },
        nodes={
            1: NodeTick(users_online=len(users), ips_online=sum(c for c, _, _ in users.values()))
        },
    )


def test_step_overages_opens_for_the_users_over_their_own_allowance() -> None:
    tick = make_tick({1: (3, 3, True), 2: (3, 3, True), 3: (2, 2, True)})
    out = step_overages({}, tick, {1: 2, 2: 3, 3: 2}, close_after_s=HOUR)
    assert [e.user_id for e in out.events] == [1]
    assert set(out.states) == {1}
    assert out.states[1] == state(started=T0, allowed=2, max_sustained=3)


def test_step_overages_events_are_in_user_id_order() -> None:
    tick = make_tick({9: (3, 3, True), 2: (4, 4, True), 5: (3, 3, True)})
    out = step_overages({}, tick, {9: 1, 2: 1, 5: 1}, close_after_s=HOUR)
    assert [e.user_id for e in out.events] == [2, 5, 9]


def test_users_missing_from_allowed_are_skipped_entirely() -> None:
    tick = make_tick({1: (9, 9, True), 2: (9, 9, True)})
    stale = {2: state()}
    out = step_overages(stale, tick, {1: 2}, close_after_s=HOUR)  # 2 is not a participant
    assert {e.user_id for e in out.events} == {1}
    assert 2 not in out.states  # its stored episode is neither updated nor closed


def test_a_user_with_no_limit_never_opens_and_closes_an_open_episode() -> None:
    tick = make_tick({1: (9, 9, True)})
    out = step_overages({}, tick, {1: None}, close_after_s=HOUR)
    assert out.events == ()
    assert out.states == {}
    out = step_overages({1: state()}, tick, {1: None}, close_after_s=HOUR)
    assert isinstance(out.events[0], OverageClosed)
    assert out.states == {1: None}


def test_an_offline_user_with_an_open_episode_is_evaluated_as_zero_devices() -> None:
    tick = make_tick({})  # warm and clean: the implied row is S=0, exact
    out = step_overages({1: state()}, tick, {1: 2}, close_after_s=HOUR)
    assert out.states[1] is not None
    assert out.states[1].below_since == T0  # the streak starts: nobody is online
    later = make_tick({}, t=T0 + HOUR)
    out2 = step_overages({1: out.states[1]}, later, {1: 2}, close_after_s=HOUR)
    assert out2.states == {1: None}
    assert isinstance(out2.events[0], OverageClosed)


def test_an_offline_user_is_frozen_while_the_window_is_not_trustworthy() -> None:
    running = state(below=T0)
    for tick in (
        make_tick({}, warm=False),  # not enough ticks yet (a worker restart)
        make_tick({}, window_partial=True, partial=True),  # a failed poll in the window
        make_tick({}, window_partial=True),
    ):
        out = step_overages({1: running}, tick, {1: 2}, close_after_s=0)
        assert out.states == {}, tick
        assert out.events == ()


def test_unchanged_episodes_are_not_reported() -> None:
    running = state(max_sustained=3, alerted=3)
    tick = make_tick({1: (3, 3, True)})
    out = step_overages({1: running}, tick, {1: 2}, close_after_s=HOUR)
    assert out.states == {}
    assert out.events == ()


def test_a_changed_streak_is_reported_as_a_state_change() -> None:
    tick = make_tick({1: (2, 2, True)})
    out = step_overages({1: state()}, tick, {1: 2}, close_after_s=HOUR)
    assert out.states == {1: state(below=T0)}
    assert out.events == ()


def test_users_without_a_positive_s_do_not_open_anything() -> None:
    tick = make_tick({1: (3, None, False), 2: (3, 0, True)}, warm=False)
    out = step_overages({}, tick, {1: 0, 2: 0}, close_after_s=HOUR)
    assert out.events == ()
    assert out.states == {}


def test_dedup_keys() -> None:
    assert devover_dedup_key(12) == "devover:12"
    assert devover_dedup_key(12, 4) == "devover:12:max:4"
    assert devover_dedup_key(12, escalation_max=7) == "devover:12:max:7"
    assert devover_dedup_key(12, 0) == "devover:12:max:0"  # zero is a value, not "no escalation"


# --- the whole pipeline: tracker plus episodes (design 15 scenarios) --------------------------


def simulate(
    schedule: list[Mapping[int, Mapping[int, frozenset[str]] | None]],
    *,
    allowed: int | None = 2,
    hold_minutes: int = 60,
    tracker: DeviceTracker | None = None,
) -> tuple[list[OverageEvent], OverageState | None]:
    tracker = tracker or DeviceTracker(episode_close_minutes=hold_minutes)
    states: dict[int, OverageState] = {}
    events: list[OverageEvent] = []
    for i, sets in enumerate(schedule):
        tick = tracker.observe_tick(T0 + i * P, sets)
        step_result = step_overages(
            states, tick, {1: allowed}, close_after_s=tracker.settings.close_after_s
        )
        events.extend(step_result.events)
        for uid, new in step_result.states.items():
            if new is None:
                states.pop(uid, None)
            else:
                states[uid] = new
    return events, states.get(1)


def three_ips_on_two_nodes() -> Mapping[int, Mapping[int, frozenset[str]] | None]:
    return {1: {1: frozenset({"a", "b"})}, 2: {1: frozenset({"b", "c"})}}


QUIET: Mapping[int, Mapping[int, frozenset[str]] | None] = {1: {}, 2: {}}


@pytest.mark.parametrize(
    ("minutes_of_ticks", "opened"),
    [(9, 0), (10, 0), (11, 1), (12, 1), (40, 1)],
)
def test_three_ips_on_a_two_device_plan_flag_exactly_once_from_eleven_ticks(
    minutes_of_ticks: int, opened: int
) -> None:
    schedule = [QUIET] * 15 + [three_ips_on_two_nodes()] * minutes_of_ticks
    events, state_after = simulate(schedule, allowed=2)
    assert len([e for e in events if isinstance(e, OverageOpened)]) == opened
    assert [type(e) for e in events] == [OverageOpened] * opened  # nothing else happens
    assert (state_after is not None) == bool(opened)


def test_the_flag_rises_on_the_eleventh_tick_of_presence() -> None:
    schedule = [QUIET] * 15 + [three_ips_on_two_nodes()] * 11
    events, _ = simulate(schedule)
    assert len(events) == 1
    opened = events[0]
    assert isinstance(opened, OverageOpened)
    assert opened.t == T0 + (15 + 10) * P  # the 11th tick of presence
    assert (opened.allowed, opened.sustained) == (2, 3)


def test_a_cold_start_flags_on_the_eleventh_tick_overall() -> None:
    events, _ = simulate([three_ips_on_two_nodes()] * 11)
    assert len(events) == 1
    assert events[0].t == T0 + 10 * P


def test_a_cold_start_with_ten_ticks_flags_nothing() -> None:
    events, state_after = simulate([three_ips_on_two_nodes()] * 10)
    assert events == []
    assert state_after is None


def test_a_plan_with_three_devices_is_not_flagged_by_three_ips() -> None:
    events, _ = simulate([three_ips_on_two_nodes()] * 40, allowed=3)
    assert events == []


def test_no_limit_is_never_flagged() -> None:
    events, _ = simulate([three_ips_on_two_nodes()] * 40, allowed=None)
    assert events == []


def test_the_episode_escalates_when_a_fourth_device_is_sustained() -> None:
    four = {1: {1: frozenset({"a", "b"})}, 2: {1: frozenset({"c", "d"})}}
    schedule = [QUIET] * 12 + [three_ips_on_two_nodes()] * 15 + [four] * 15
    events, state_after = simulate(schedule)
    kinds = [type(e).__name__ for e in events]
    assert kinds == ["OverageOpened", "OverageEscalated"]
    escalated = events[1]
    assert isinstance(escalated, OverageEscalated)
    assert escalated.sustained == 4
    # S rises to 4 only once all 11 ticks have 4 keys
    first_four = T0 + (12 + 15) * P
    assert escalated.t == first_four + 10 * P
    assert state_after is not None
    assert state_after.max_sustained == 4


def test_the_episode_closes_after_sixty_minutes_below_the_limit_and_not_before() -> None:
    schedule = [QUIET] * 12 + [three_ips_on_two_nodes()] * 15
    # one device goes away: c (and with it S, a minimum) drops to 2 on the very next tick
    two = {1: {1: frozenset({"a", "b"})}, 2: {1: frozenset({"b"})}}
    for tail, closes in [(59, False), (60, False), (61, True), (75, True)]:
        events, state_after = simulate(schedule + [two] * tail)
        closed = [e for e in events if isinstance(e, OverageClosed)]
        assert bool(closed) == closes, tail
        assert (state_after is None) == closes
    events, _ = simulate(schedule + [two] * 80)
    closed = [e for e in events if isinstance(e, OverageClosed)]
    opened = [e for e in events if isinstance(e, OverageOpened)]
    assert len(opened) == 1
    assert len(closed) == 1
    # S <= 2 from the first tick with 2 keys; the episode closes exactly 60 minutes later
    below_from = T0 + (12 + 15) * P
    assert closed[0].t == below_from + 3600
    assert closed[0].below_since == below_from
    assert closed[0].reason is CloseReason.BELOW_HOLD


def test_a_failed_poll_cannot_close_or_open_an_episode_early() -> None:
    # Node 2 goes down for good while the user still has 3 devices: S falls to 2 from the
    # lower bound alone, but the hold never completes because those ticks are untrustworthy.
    on = three_ips_on_two_nodes()
    down = {1: {1: frozenset({"a", "b"})}, 2: None}
    events, state_after = simulate([QUIET] * 12 + [on] * 15 + [down] * 200)
    assert [type(e) for e in events] == [OverageOpened]
    assert state_after is not None
    assert state_after.below_since is None


def test_worker_restart_keeps_the_open_episode_and_does_not_reopen_it() -> None:
    on = three_ips_on_two_nodes()
    tracker = DeviceTracker()
    states: dict[int, OverageState] = {}
    events: list[OverageEvent] = []

    def advance(sets: Mapping[int, Mapping[int, frozenset[str]] | None], i: int) -> None:
        tick = tracker.observe_tick(T0 + i * P, sets)
        result = step_overages(states, tick, {1: 2}, close_after_s=HOUR)
        events.extend(result.events)
        for uid, new in result.states.items():
            if new is None:
                states.pop(uid, None)
            else:
                states[uid] = new

    for i in range(20):
        advance(on, i)
    assert [type(e) for e in events] == [OverageOpened]
    tracker.reset()  # the worker restarts; the open episode survives in the database
    for i in range(20, 20 + 25):
        advance(on, i)
    assert [type(e) for e in events] == [OverageOpened]  # no second notification
    assert 1 in states
    assert states[1].below_since is None


def test_two_separate_overages_give_two_episodes() -> None:
    on = three_ips_on_two_nodes()
    # in between the user is quiet for more than the hold
    schedule = [QUIET] * 12 + [on] * 15 + [QUIET] * 90 + [on] * 15
    events, state_after = simulate(schedule)
    assert [type(e).__name__ for e in events] == [
        "OverageOpened",
        "OverageClosed",
        "OverageOpened",
    ]
    assert state_after is not None
