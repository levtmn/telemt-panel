"""Reviewer's checks of the device tracker and the episode machine (design 6.3).

Everything here is written independently of the implementation: the oracles below re-derive the
design text (``K = W*60/P + 1`` ticks, the union over nodes, ``S`` = minimum over the window,
a failed poll contributes nothing) with plain lists and no shared helpers.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.devices import (
    CloseReason,
    DeviceTracker,
    OverageClosed,
    OverageEscalated,
    OverageEvent,
    OverageOpened,
    OverageState,
    step_overage,
    step_overages,
)
from tests.unit.test_devices_overage import make_tick

T0 = 1_790_000_040
USERS = (1, 2, 3)
NODES = (1, 2, 3)
POOL = ("k0", "k1", "k2", "k3", "k4")

NodeSets = Mapping[int, Mapping[int, frozenset[str]] | None]


# --- the oracle: a transcript of (time, node data) and brute-force answers --------------------


@dataclass(frozen=True)
class Step:
    """One call of ``observe_tick``: its offset in periods from the previous call and the data."""

    gap: int  # 1 = the regular next tick; anything else restarts the window
    data: dict[int, dict[int, frozenset[str]] | None]  # absent node = not polled


def oracle_union(data: Mapping[int, Mapping[int, frozenset[str]] | None], user: int) -> int:
    """c: distinct keys over the nodes that answered (a failed or absent node adds nothing)."""
    seen: set[str] = set()
    for answer in data.values():
        if answer is not None:
            seen.update(answer.get(user, ()))
    return len(seen)


def oracle_partial(data: Mapping[int, Mapping[int, frozenset[str]] | None]) -> bool:
    answered = [n for n, a in data.items() if a is not None]
    failed = [n for n, a in data.items() if a is None]
    return bool(failed) or not answered


def oracle_replay(
    steps: Sequence[Step], sustain: int, users: Sequence[int] = USERS
) -> list[dict[str, object]]:
    """For every step: the run length so far and, per user, c, S (None while cold) and exactness."""
    k = sustain + 1  # period 60 s: K = W*60/60 + 1
    out: list[dict[str, object]] = []
    run: list[Step] = []  # the steps of the current gapless run
    for i, step in enumerate(steps):
        if i == 0 or step.gap != 1:
            run = []
        run.append(step)
        window = run[-k:]
        row: dict[str, object] = {
            "len": len(run),
            "partial": oracle_partial(step.data),
            "window_partial": any(oracle_partial(s.data) for s in window),
            "users": {},
        }
        for user in users:
            counts = [oracle_union(s.data, user) for s in window]
            cold = len(run) < k
            row["users"][user] = {  # type: ignore[index]
                "c": counts[-1],
                "s": None if cold else min(counts),
                "exact": (not cold) and not any(oracle_partial(s.data) for s in window),
            }
        out.append(row)
    return out


@st.composite
def transcripts(draw: st.DrawFn) -> tuple[int, list[Step]]:
    sustain = draw(st.sampled_from([1, 2, 4, 10]))
    length = draw(st.integers(1, 45))
    base = {
        (n, u): frozenset(draw(st.lists(st.sampled_from(POOL), max_size=4)))
        for n in NODES
        for u in USERS
    }
    steps: list[Step] = []
    for _ in range(length):
        gap = draw(st.sampled_from([1] * 14 + [0, 2, -3]))
        data: dict[int, dict[int, frozenset[str]] | None] = {}
        for n in NODES:
            mode = draw(st.sampled_from(["ok"] * 8 + ["failed", "failed", "absent"]))
            if mode == "absent":
                continue
            if mode == "failed":
                data[n] = None
                continue
            data[n] = {
                u: (frozenset() if draw(st.integers(0, 9)) == 0 else base[(n, u)]) for u in USERS
            }
        steps.append(Step(gap=gap, data=data))
    return sustain, steps


def feed(sustain: int, steps: Sequence[Step]) -> list[object]:
    tracker = DeviceTracker(sustain_minutes=sustain)
    t = T0
    results = []
    for i, step in enumerate(steps):
        t = T0 if i == 0 else t + 60 * step.gap
        results.append(tracker.observe_tick(t, step.data))
    return results


@settings(derandomize=True, max_examples=300, deadline=None)
@given(transcripts())
def test_the_tracker_agrees_with_an_independent_oracle_over_gaps_failures_and_absent_nodes(
    transcript: tuple[int, list[Step]],
) -> None:
    sustain, steps = transcript
    expected = oracle_replay(steps, sustain)
    for i, result in enumerate(feed(sustain, steps)):
        want = expected[i]
        assert result.ticks_in_window == min(want["len"], sustain + 1)  # type: ignore[attr-defined,call-overload]
        assert result.warm == (want["len"] >= sustain + 1)  # type: ignore[attr-defined,operator]
        assert result.partial == want["partial"]  # type: ignore[attr-defined]
        assert result.window_partial == want["window_partial"]  # type: ignore[attr-defined]
        assert result.restarted == (want["len"] == 1)  # type: ignore[attr-defined]
        for user in USERS:
            row = result.user_tick(user)  # type: ignore[attr-defined]
            exp = want["users"][user]  # type: ignore[index]
            assert row.c == exp["c"], (i, user)
            assert row.s == exp["s"], (i, user)
            assert row.s_exact == exp["exact"], (i, user)


@st.composite
def pairs_true_and_lossy(
    draw: st.DrawFn,
) -> tuple[int, list[Step], list[Step]]:
    sustain, steps = draw(transcripts())
    lossy: list[Step] = []
    for step in steps:
        data = dict(step.data)
        for n in list(data):
            if data[n] is not None and draw(st.integers(0, 6)) == 0:
                data[n] = None
        lossy.append(Step(gap=step.gap, data=data))
    return sustain, steps, lossy


@settings(derandomize=True, max_examples=300, deadline=None)
@given(pairs_true_and_lossy())
def test_a_failed_poll_never_raises_c_or_s_and_never_creates_a_user(
    pair: tuple[int, list[Step], list[Step]],
) -> None:
    sustain, truth, lossy = pair
    for good, bad in zip(feed(sustain, truth), feed(sustain, lossy), strict=True):
        assert set(bad.users) <= set(good.users)  # type: ignore[attr-defined]
        assert bad.warm == good.warm  # type: ignore[attr-defined]
        for user in USERS:
            g, b = good.user_tick(user), bad.user_tick(user)  # type: ignore[attr-defined]
            assert b.c <= g.c
            assert (b.s is None) == (g.s is None)
            if b.s is not None and g.s is not None:
                assert b.s <= g.s  # S_partial <= S_true
            if b.s_exact:
                assert b.s == g.s  # a clean window gives the true value
            assert set(b.keys) <= set(g.keys)
            for key, count in b.window_counts.items():
                assert count <= g.window_counts[key]


@st.composite
def truth_and_lossy(draw: st.DrawFn) -> tuple[int, list[Step], list[Step]]:
    """A transcript in which every polled node answers, and the same one with polls knocked out.

    The knocked-out polls are the ``None`` entries of the second transcript: the panel could not
    read that node at that minute, although the devices were there.
    """
    sustain = draw(st.sampled_from([1, 2, 4, 10]))
    length = draw(st.integers(1, 45))
    base = {
        (n, u): frozenset(draw(st.lists(st.sampled_from(POOL), max_size=4)))
        for n in NODES
        for u in USERS
    }
    truth: list[Step] = []
    lossy: list[Step] = []
    for _ in range(length):
        gap = draw(st.sampled_from([1] * 14 + [0, 2, -3]))
        whole: dict[int, dict[int, frozenset[str]] | None] = {}
        broken: dict[int, dict[int, frozenset[str]] | None] = {}
        for n in NODES:
            if draw(st.integers(0, 9)) == 0:
                continue  # not polled at all (paused node): absent from both transcripts
            answer = {
                u: (frozenset() if draw(st.integers(0, 9)) == 0 else base[(n, u)]) for u in USERS
            }
            whole[n] = answer
            broken[n] = None if draw(st.integers(0, 4)) == 0 else answer
        truth.append(Step(gap=gap, data=whole))
        lossy.append(Step(gap=gap, data=broken))
    return sustain, truth, lossy


@settings(derandomize=True, max_examples=250, deadline=None)
@given(truth_and_lossy())
def test_sustained_with_failed_polls_never_exceeds_the_brute_force_truth(
    triple: tuple[int, list[Step], list[Step]],
) -> None:
    """Design 6.3.4: ``c_partial <= c_true`` pointwise, hence ``S_partial <= S_true``.

    The right-hand side is the oracle's brute-force value over the transcript without failures;
    the left-hand side is the tracker fed the transcript with failures. A tick with a clean window
    must give the true value exactly.
    """
    sustain, truth, lossy = triple
    expected = oracle_replay(truth, sustain)
    for i, result in enumerate(feed(sustain, lossy)):
        want = expected[i]
        for user in USERS:
            exp = want["users"][user]  # type: ignore[index]
            got = result.user_tick(user)  # type: ignore[attr-defined]
            assert got.c <= exp["c"], (i, user)
            assert (got.s is None) == (exp["s"] is None), (i, user)
            if got.s is not None:
                assert got.s <= exp["s"], (i, user)  # S_partial <= S_true
                if got.s_exact:
                    assert got.s == exp["s"], (i, user)


# --- exact boundaries of the design numbers (every period setting) ----------------------------


@pytest.mark.parametrize(("sustain", "period"), [(10, 60), (1, 60), (5, 30), (2, 20)])
def test_presence_for_w_minutes_does_not_count_and_one_more_tick_does(
    sustain: int, period: int
) -> None:
    """K = W*60/P + 1 ticks span exactly W minutes; one tick fewer is a shorter presence."""
    k = sustain * 60 // period + 1
    for present, flagged in [(k - 2, False), (k - 1, False), (k, True), (k + 1, True)]:
        if present < 1:
            continue
        tracker = DeviceTracker(sustain_minutes=sustain, period_s=period)
        t = T0
        for _ in range(k + 3):  # a warm, empty window first
            tracker.observe_tick(t, {1: {}})
            t += period
        last = None
        for _ in range(present):
            last = tracker.observe_tick(t, {1: {7: frozenset({"a"})}})
            t += period
        assert last is not None
        assert last.user_tick(7).s == (1 if flagged else 0), (k, present)
        assert last.user_tick(7).c == 1


# --- episode machine: invariants over random input --------------------------------------------


@st.composite
def episode_runs(draw: st.DrawFn) -> tuple[int, list[tuple[int | None, bool, int | None]]]:
    hold_minutes = draw(st.sampled_from([0, 1, 3, 10]))
    length = draw(st.integers(1, 60))
    items = []
    for _ in range(length):
        s = draw(st.one_of(st.none(), st.integers(0, 6)))
        partial = draw(st.booleans()) if s is not None else True
        allowed = draw(st.sampled_from([None, 0, 1, 2, 2, 2, 3, 4]))
        items.append((s, partial, allowed))
    return hold_minutes, items


@settings(derandomize=True, max_examples=300, deadline=None)
@given(episode_runs())
def test_episode_invariants_hold_for_any_input(
    run: tuple[int, list[tuple[int | None, bool, int | None]]],
) -> None:
    hold_minutes, items = run
    hold = hold_minutes * 60
    state: OverageState | None = None
    events: list[OverageEvent] = []
    trail: list[tuple[int, int | None, bool, int | None]] = []
    for i, (s, partial, allowed) in enumerate(items):
        t = T0 + i * 60
        trail.append((t, s, partial, allowed))
        before = state
        out = step_overage(
            state, user_id=1, t=t, sustained=s, partial=partial, allowed=allowed, close_after_s=hold
        )
        state = out.state
        events.extend(out.events)
        kinds = [type(e) for e in out.events]
        # at most one event per tick; an open episode never reopens within the same tick
        assert len(out.events) <= 1
        if before is None:
            assert kinds in ([], [OverageOpened])
            if kinds:
                assert s is not None
                assert allowed is not None
                assert s > allowed  # opening needs a defined S strictly above the allowance
            else:
                assert state is None
        else:
            assert OverageOpened not in kinds
            if allowed is None:
                assert kinds == [OverageClosed]  # the limit was lifted
            if kinds == [OverageClosed]:
                assert state is None
                closed = out.events[0]
                assert isinstance(closed, OverageClosed)
                if closed.reason is CloseReason.BELOW_HOLD:
                    assert allowed is not None
                    assert s is not None
                    assert not partial  # only an exact tick closes
                    assert s <= allowed  # ... and only below the limit
                    assert closed.below_since is not None
                    assert t - closed.below_since >= hold  # after the full hold time
                    # the streak start was itself an exact tick at or below the limit
                    start = [x for x in trail if x[0] == closed.below_since]
                    assert start
                    assert start[0][1] is not None
                    assert start[0][2] is False
                else:
                    assert closed.reason is CloseReason.ALLOWANCE_RAISED
                    assert (allowed is None) or (s is not None and not partial and s <= allowed)
                    assert (allowed is None) or allowed > before.allowed
            else:
                assert state is not None
                if s is not None and allowed is not None and s > allowed:
                    assert state.below_since is None  # being over breaks the streak
        # the announced maximum never lags the sustained maximum
        if state is not None:
            assert state.alerted_max >= state.max_sustained >= 0
        if before is not None and state is not None:
            assert state.max_sustained >= before.max_sustained  # a peak never falls
            assert state.alerted_max >= before.alerted_max
            assert state.started_at == before.started_at
    opened = [e for e in events if isinstance(e, OverageOpened)]
    closed_events = [e for e in events if isinstance(e, OverageClosed)]
    # open and close alternate: never two openings without a closing in between
    assert 0 <= len(opened) - len(closed_events) <= 1


@settings(derandomize=True, max_examples=200, deadline=None)
@given(episode_runs())
def test_escalations_within_one_episode_strictly_increase(
    run: tuple[int, list[tuple[int | None, bool, int | None]]],
) -> None:
    hold_minutes, items = run
    state: OverageState | None = None
    last_announced: int | None = None
    for i, (s, partial, allowed) in enumerate(items):
        out = step_overage(
            state,
            user_id=1,
            t=T0 + i * 60,
            sustained=s,
            partial=partial,
            allowed=allowed,
            close_after_s=hold_minutes * 60,
        )
        for event in out.events:
            if isinstance(event, OverageOpened):
                last_announced = event.sustained
            elif isinstance(event, OverageEscalated):
                assert last_announced is not None
                assert event.sustained > last_announced
                assert event.previous_max == last_announced
                last_announced = event.sustained
            elif isinstance(event, OverageClosed):
                last_announced = None
        state = out.state


# --- the allowance change that cannot be decided at once (design: "closes immediately") -------


def open_state(allowed: int = 2, peak: int = 3, below: int | None = None) -> OverageState:
    return OverageState(
        started_at=T0, allowed=allowed, max_sustained=peak, alerted_max=peak, below_since=below
    )


@pytest.mark.parametrize(("s", "partial"), [(None, True), (None, False), (2, True), (3, True)])
def test_a_raise_that_cannot_be_decided_is_remembered_until_a_clean_tick(
    s: int | None, partial: bool
) -> None:
    """The allowance grew to 3 while S is unknown or only a lower bound: no verdict yet.

    The raise must not be forgotten: the first tick with an exact S at or below the new allowance
    closes the episode at once instead of starting a 60-minute hold.
    """
    state: OverageState | None = open_state(allowed=2, peak=3)
    out = step_overage(
        state, user_id=7, t=T0, sustained=s, partial=partial, allowed=3, close_after_s=3600
    )
    assert out.events == ()
    assert out.state is not None
    assert out.state.below_since is None  # nothing is decided, nothing starts
    again = step_overage(
        out.state, user_id=7, t=T0 + 60, sustained=3, partial=False, allowed=3, close_after_s=3600
    )
    assert again.state is None
    assert again.events == (OverageClosed(7, T0 + 60, CloseReason.ALLOWANCE_RAISED, 3, 3, None),)


def test_a_raise_decided_as_still_over_is_not_a_later_immediate_close() -> None:
    """The allowance grew to 3 but S is 4: the episode follows the new value and holds normally."""
    out = step_overage(
        open_state(allowed=2, peak=4),
        user_id=7,
        t=T0,
        sustained=4,
        partial=False,
        allowed=3,
        close_after_s=3600,
    )
    assert out.state is not None
    assert out.state.allowed == 3
    later = step_overage(
        out.state, user_id=7, t=T0 + 60, sustained=3, partial=False, allowed=3, close_after_s=3600
    )
    assert later.events == ()
    assert later.state is not None
    assert later.state.below_since == T0 + 60  # the ordinary hold, not an immediate close


def test_a_lowered_and_restored_allowance_on_undecidable_ticks_is_no_raise() -> None:
    state: OverageState | None = open_state(allowed=3, peak=4)
    for allowed in (2, 3):
        out = step_overage(
            state, user_id=7, t=T0, sustained=None, partial=True, allowed=allowed, close_after_s=0
        )
        assert out.events == ()
        state = out.state
    out = step_overage(
        state, user_id=7, t=T0 + 60, sustained=3, partial=False, allowed=3, close_after_s=3600
    )
    assert out.events == ()  # 3 -> 2 -> 3 is not a growth; the hold starts
    assert out.state is not None
    assert out.state.below_since == T0 + 60


def test_the_undecided_raise_is_remembered_across_step_overages_for_an_offline_user() -> None:
    """Through the whole-tick function: the offline user is judged only on clean warm ticks."""
    cold = make_tick({}, warm=False)
    out = step_overages({1: open_state(allowed=2)}, cold, {1: 3}, close_after_s=3600)
    assert out.events == ()
    assert out.states == {}  # nothing changed, so the stored episode keeps its old allowance
    clean = make_tick({}, t=T0 + 60)
    out = step_overages({1: open_state(allowed=2)}, clean, {1: 3}, close_after_s=3600)
    assert [type(e) for e in out.events] == [OverageClosed]
    closed = out.events[0]
    assert isinstance(closed, OverageClosed)
    assert closed.reason is CloseReason.ALLOWANCE_RAISED


def test_a_single_sustained_device_is_over_a_zero_device_allowance() -> None:
    """With zero devices allowed, S = 1 opens an episode; S = 0 (online, not sustained) does not."""
    over = step_overages({}, make_tick({1: (1, 1, True)}), {1: 0}, close_after_s=3600)
    assert [type(e) for e in over.events] == [OverageOpened]
    opened = over.events[0]
    assert isinstance(opened, OverageOpened)
    assert (opened.allowed, opened.sustained) == (0, 1)
    assert set(over.states) == {1}
    quiet = step_overages({}, make_tick({1: (1, 0, True)}), {1: 0}, close_after_s=3600)
    assert quiet.events == ()
    assert quiet.states == {}
