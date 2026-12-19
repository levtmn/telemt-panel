"""The sustained-devices window (design 6.3): tracker, settings, hypothesis oracle."""

from __future__ import annotations

from collections.abc import Mapping

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.devices import (
    DeviceSettings,
    DeviceTracker,
    NodeTick,
    TickResult,
    UserTick,
)
from mtpanel.domain.ipnorm import classify_ips, normalize_excluded

T0 = 1_790_000_040  # a multiple of 60
P = 60

NodeSets = Mapping[int, Mapping[int, frozenset[str]] | None]


def fs(*names: str) -> frozenset[str]:
    return frozenset(names)


def run(
    tracker: DeviceTracker, ticks: list[NodeSets], *, start: int = T0, period: int = P
) -> list[TickResult]:
    return [tracker.observe_tick(start + i * period, sets) for i, sets in enumerate(ticks)]


# --- DeviceSettings -------------------------------------------------------------------------


def test_defaults_give_the_design_numbers() -> None:
    s = DeviceSettings()
    assert (s.sustain_minutes, s.period_s, s.episode_close_minutes) == (10, 60, 60)
    assert (s.ipv4_prefix, s.ipv6_prefix) == (32, 64)
    assert s.window_ticks == 11  # K = W*60/P + 1
    assert s.close_after_s == 3600
    assert s.max_presence_gap_s == 120  # 2P


@pytest.mark.parametrize(
    ("sustain", "period", "k"),
    [(10, 60, 11), (1, 60, 2), (5, 30, 11), (10, 20, 31), (2, 120, 2), (1, 1, 61)],
)
def test_window_ticks_formula(sustain: int, period: int, k: int) -> None:
    assert DeviceSettings(sustain_minutes=sustain, period_s=period).window_ticks == k
    assert DeviceTracker(sustain_minutes=sustain, period_s=period).window_ticks == k


@pytest.mark.parametrize(
    "kwargs",
    [
        {"sustain_minutes": 0},
        {"sustain_minutes": -1},
        {"period_s": 0},
        {"period_s": -60},
        {"episode_close_minutes": -1},
        {"sustain_minutes": 1, "period_s": 7},  # 60 s is not a whole number of 7 s periods
        {"sustain_minutes": True},
        {"period_s": 60.0},
        {"ipv4_prefix": 0},
        {"ipv6_prefix": 129},
    ],
)
def test_settings_validation(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError, match=r"."):
        DeviceSettings(**kwargs)  # type: ignore[arg-type]


def test_episode_close_minutes_may_be_zero() -> None:
    assert DeviceSettings(episode_close_minutes=0).close_after_s == 0


def test_from_values_reads_the_devices_keys() -> None:
    s = DeviceSettings.from_values(
        {
            "devices.sustain_minutes": 5,
            "devices.episode_close_minutes": 30,
            "devices.ipv4_prefix": 24,
            "devices.ipv6_prefix": 56,
            "unrelated": 1,
        }
    )
    assert (s.sustain_minutes, s.episode_close_minutes, s.ipv4_prefix, s.ipv6_prefix) == (
        5,
        30,
        24,
        56,
    )
    assert DeviceSettings.from_values({}) == DeviceSettings()
    assert DeviceSettings.from_values({"devices.sustain_minutes": 1}, period_s=30).window_ticks == 3


@pytest.mark.parametrize(
    ("values", "needle"),
    [
        ({"devices.sustain_minutes": "10"}, "devices.sustain_minutes"),
        ({"devices.sustain_minutes": True}, "devices.sustain_minutes"),
        ({"devices.sustain_minutes": -3}, "devices.sustain_minutes"),
        ({"devices.ipv4_prefix": 40}, "ipv4_prefix"),
        ({"devices.episode_close_minutes": None}, "devices.episode_close_minutes"),
        ({"devices.sustain_minutes": 0}, "invalid setting devices.sustain_minutes"),
        ({"devices.ipv4_prefix": 0}, "invalid setting devices.ipv4_prefix"),
        ({"devices.ipv6_prefix": 0}, "invalid setting devices.ipv6_prefix"),
        ({"devices.episode_close_minutes": -1}, "invalid setting devices.episode_close_minutes"),
    ],
)
def test_from_values_rejects_bad_values_naming_the_key(
    values: dict[str, object], needle: str
) -> None:
    with pytest.raises(ValueError, match=needle):
        DeviceSettings.from_values(values)


def test_from_values_accepts_the_smallest_legal_values() -> None:
    s = DeviceSettings.from_values(
        {
            "devices.sustain_minutes": 1,
            "devices.episode_close_minutes": 0,
            "devices.ipv4_prefix": 1,
            "devices.ipv6_prefix": 1,
        }
    )
    assert (s.sustain_minutes, s.episode_close_minutes, s.ipv4_prefix, s.ipv6_prefix) == (
        1,
        0,
        1,
        1,
    )


def test_tracker_constructor_validates_and_exposes_settings() -> None:
    with pytest.raises(ValueError, match="sustain_minutes"):
        DeviceTracker(sustain_minutes=0)
    tracker = DeviceTracker(sustain_minutes=3, period_s=30, episode_close_minutes=5)
    assert tracker.settings == DeviceSettings(3, 30, 5)
    assert DeviceTracker.from_settings(tracker.settings).settings == tracker.settings


# --- the window: when is S defined and what is it -------------------------------------------


def steady(n: int, users: Mapping[int, frozenset[str]], node: int = 1) -> list[NodeSets]:
    return [{node: users} for _ in range(n)]


def test_s_is_none_until_k_ticks_were_processed() -> None:
    tracker = DeviceTracker()
    results = run(tracker, steady(12, {1: fs("a", "b")}))
    assert [r.ticks_in_window for r in results] == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 11]
    assert [r.warm for r in results] == [False] * 10 + [True, True]
    assert [r.users[1].s for r in results] == [None] * 10 + [2, 2]
    assert [r.users[1].c for r in results] == [2] * 12
    assert results[0].restarted is True
    assert all(not r.restarted for r in results[1:])


def test_ten_minutes_of_presence_do_not_count_eleven_do() -> None:
    """Presence at 10 ticks (9 minutes between first and last) is not enough, 11 ticks are."""
    for present, expected in [(9, 0), (10, 0), (11, 3), (12, 3)]:
        tracker = DeviceTracker()
        idle: list[NodeSets] = [{1: {}} for _ in range(11)]  # warm window, nobody online
        on: list[NodeSets] = steady(present, {1: fs("a", "b", "c")})
        results = run(tracker, idle + on)
        last = results[-1]
        assert last.warm
        assert last.user_tick(1).s == expected, present
        assert last.users[1].c == 3
        sustained = [r.user_tick(1).s for r in results[len(idle) :]]
        # S first reaches 3 on the 11th tick of presence, never earlier
        assert (3 in sustained) == (present >= 11)
        if present >= 11:
            assert sustained.index(3) == 10


def test_sustained_is_the_minimum_over_the_last_k_ticks() -> None:
    tracker = DeviceTracker()
    counts = [3, 3, 3, 3, 3, 1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3]
    sets: list[NodeSets] = [{1: {1: fs(*[f"ip{i}" for i in range(n)])}} for n in counts]
    results = run(tracker, sets)
    sustained = [r.users[1].s for r in results]
    # the dip of tick 5 holds S at 1 while it is inside the window (ticks 5..15)
    assert sustained[:10] == [None] * 10
    assert sustained[10:16] == [1, 1, 1, 1, 1, 1]
    assert sustained[16] == 3  # tick 5 left the window


def test_window_boundary_the_oldest_tick_leaves_after_exactly_k_ticks() -> None:
    tracker = DeviceTracker()
    sets: list[NodeSets] = [{1: {1: fs("a")}}]  # one tick with 1 IP...
    sets += [{1: {1: fs("a", "b")}} for _ in range(11)]  # ...then 2 IPs
    results = run(tracker, sets)
    assert results[10].users[1].s == 1  # window = ticks 0..10, still contains the 1-IP tick
    assert results[11].users[1].s == 2  # window = ticks 1..11


def test_the_union_is_taken_across_nodes_and_counts_each_key_once() -> None:
    tracker = DeviceTracker()
    tick = {
        1: {7: fs("a", "b")},
        2: {7: fs("b", "c")},  # b is the same device on both nodes
        3: {7: fs("d")},
    }
    result = tracker.observe_tick(T0, tick)
    user = result.users[7]
    assert user.c == 4
    assert user.keys == {"a": (1,), "b": (1, 2), "c": (2,), "d": (3,)}
    assert user.per_node == {1: 2, 2: 2, 3: 1}


def test_users_are_independent() -> None:
    tracker = DeviceTracker()
    sets: list[NodeSets] = [{1: {1: fs("a", "b"), 2: fs("x")}, 2: {2: fs("y")}}] * 11
    last = run(tracker, sets)[-1]
    assert (last.users[1].c, last.users[1].s) == (2, 2)
    assert (last.users[2].c, last.users[2].s) == (2, 2)


def test_keys_nodes_and_counts_are_sorted_and_deterministic() -> None:
    tracker = DeviceTracker()
    result = tracker.observe_tick(T0, {3: {1: fs("z", "a")}, 1: {1: fs("m")}, 2: {1: fs("a")}})
    user = result.users[1]
    assert list(user.keys) == ["a", "m", "z"]
    assert user.keys["a"] == (2, 3)
    assert list(user.per_node) == [1, 2, 3]
    assert list(result.users) == [1]


def test_empty_sets_do_not_make_a_user_online() -> None:
    tracker = DeviceTracker()
    result = tracker.observe_tick(T0, {1: {1: frozenset(), 2: fs("a")}})
    assert set(result.users) == {2}
    assert result.nodes[1] == NodeTick(users_online=1, ips_online=1)


def test_node_ticks_count_users_and_user_ip_pairs_per_answering_node() -> None:
    tracker = DeviceTracker()
    result = tracker.observe_tick(
        T0,
        {
            1: {1: fs("a", "b"), 2: fs("a")},
            2: {1: fs("b")},
            3: None,
            4: {},
        },
    )
    assert result.nodes == {
        1: NodeTick(users_online=2, ips_online=3),
        2: NodeTick(users_online=1, ips_online=1),
        4: NodeTick(users_online=0, ips_online=0),
    }
    assert result.ok_nodes == {1, 2, 4}
    assert result.failed_nodes == {3}


def test_window_counts_hold_the_ticks_each_key_was_present() -> None:
    tracker = DeviceTracker()
    sets: list[NodeSets] = []
    for i in range(11):
        keys = {"steady"}
        if i >= 6:
            keys.add("late")  # present in the last 5 ticks
        if i == 2:
            keys.add("blip")
        sets.append({1: {1: frozenset(keys)}})
    last = run(tracker, sets)[-1]
    assert last.users[1].window_counts == {"blip": 1, "late": 5, "steady": 11}
    assert last.users[1].c == 2
    assert last.users[1].s == 1


def test_window_counts_cover_at_most_k_ticks() -> None:
    tracker = DeviceTracker()
    last = run(tracker, steady(30, {1: fs("a")}))[-1]
    assert last.users[1].window_counts == {"a": 11}


def test_window_counts_start_only_from_the_first_tick_in_the_window() -> None:
    tracker = DeviceTracker()
    first = run(tracker, steady(3, {1: fs("a")}))[-1]
    assert first.users[1].window_counts == {"a": 3}
    assert first.users[1].s is None


# --- failed polls ---------------------------------------------------------------------------


def test_a_failed_node_contributes_nothing_and_marks_the_tick_partial() -> None:
    tracker = DeviceTracker()
    result = tracker.observe_tick(T0, {1: {1: fs("a")}, 2: None})
    assert result.partial is True
    assert result.users[1].partial is True
    assert result.users[1].c == 1
    assert result.failed_nodes == {2}
    assert 2 not in result.nodes  # nothing is claimed about a node that did not answer
    assert result.users[1].per_node == {1: 1}


def test_data_is_never_carried_forward_from_an_earlier_tick() -> None:
    tracker = DeviceTracker()
    tracker.observe_tick(T0, {1: {1: fs("a", "b")}, 2: {1: fs("c")}})
    result = tracker.observe_tick(T0 + P, {1: {1: fs("a")}, 2: None})
    assert result.users[1].c == 1  # not 3: node 2's "c" is not remembered
    assert set(result.users[1].keys) == {"a"}


def test_a_failed_poll_lowers_or_keeps_s_never_raises_it() -> None:
    complete: list[NodeSets] = [{1: {1: fs("a", "b")}, 2: {1: fs("c")}} for _ in range(13)]
    failing = [dict(s) for s in complete]
    failing[11] = {1: {1: fs("a", "b")}, 2: None}
    good = run(DeviceTracker(), complete)
    bad = run(DeviceTracker(), failing)
    assert [r.users[1].s for r in good][10:] == [3, 3, 3]
    assert [r.users[1].s for r in bad][10:] == [3, 2, 2]  # tick 11 is inside the window to 21
    assert bad[11].partial
    assert bad[11].window_partial
    assert not bad[10].partial
    assert not bad[10].window_partial


def test_partial_window_flag_follows_the_window_not_just_the_tick() -> None:
    tracker = DeviceTracker()
    ticks: list[NodeSets] = [{1: {1: fs("a")}} for _ in range(30)]
    ticks[2] = {1: None}
    results = run(tracker, ticks)
    assert [r.partial for r in results] == [i == 2 for i in range(30)]
    # the failed tick stays in the window for K ticks: ticks 2..12
    assert [r.window_partial for r in results] == [2 <= i <= 12 for i in range(30)]
    assert results[12].users[1].s_exact is False
    assert results[13].users[1].s_exact is True


def test_a_restart_forgets_the_partial_ticks_of_the_old_window() -> None:
    tracker = DeviceTracker()
    ticks: list[NodeSets] = [{1: {1: fs("a")}} for _ in range(5)]
    ticks[3] = {1: None}
    run(tracker, ticks)
    # a gap restarts the window; the failed tick belongs to the old one
    fresh = [tracker.observe_tick(T0 + (20 + i) * P, {1: {1: fs("a")}}) for i in range(12)]
    assert fresh[0].restarted
    assert [r.window_partial for r in fresh] == [False] * 12
    assert fresh[-1].users[1].s_exact is True
    # an explicit reset does the same
    tracker.observe_tick(T0 + 40 * P, {1: None})
    tracker.reset()
    after = tracker.observe_tick(T0 + 41 * P, {1: {1: fs("a")}})
    assert after.partial is False
    assert after.window_partial is False


def test_s_exact_needs_a_full_window() -> None:
    tracker = DeviceTracker()
    results = run(tracker, steady(12, {1: fs("a")}))
    assert [r.users[1].s_exact for r in results] == [False] * 10 + [True, True]


def test_a_tick_without_any_answering_node_is_partial() -> None:
    no_nodes = DeviceTracker().observe_tick(T0, {})
    assert no_nodes.partial is True
    assert no_nodes.users == {}
    all_failed = DeviceTracker().observe_tick(T0, {1: None, 2: None})
    assert all_failed.partial is True
    assert all_failed.ok_nodes == frozenset()
    assert all_failed.failed_nodes == {1, 2}


def test_absent_nodes_are_not_failures() -> None:
    # A paused node is simply not in the mapping: the tick is not partial.
    result = DeviceTracker().observe_tick(T0, {1: {1: fs("a")}})
    assert result.partial is False
    assert result.failed_nodes == frozenset()


def test_a_node_with_an_empty_answer_is_a_successful_poll() -> None:
    result = DeviceTracker().observe_tick(T0, {1: {}, 2: {1: fs("a")}})
    assert result.partial is False
    assert result.ok_nodes == {1, 2}


# --- gaps, restarts ---------------------------------------------------------------------------


def test_a_skipped_tick_restarts_the_window() -> None:
    tracker = DeviceTracker()
    results = run(tracker, steady(12, {1: fs("a", "b")}))
    assert results[-1].users[1].s == 2
    after = tracker.observe_tick(T0 + 13 * P, {1: {1: fs("a", "b")}})  # tick 12 never happened
    assert after.restarted is True
    assert after.warm is False
    assert after.ticks_in_window == 1
    assert after.users[1].s is None
    # ...and the window needs K fresh ticks again
    more = [tracker.observe_tick(T0 + (14 + i) * P, {1: {1: fs("a", "b")}}) for i in range(10)]
    assert [r.users[1].s for r in more] == [None] * 9 + [2]
    assert not any(r.restarted for r in more)


@pytest.mark.parametrize("step", [0, -P, -5 * P, P - 1, P + 1, 2 * P])
def test_a_tick_that_is_not_exactly_one_period_later_restarts_the_window(step: int) -> None:
    tracker = DeviceTracker()
    run(tracker, steady(12, {1: fs("a")}))
    last = T0 + 11 * P
    result = tracker.observe_tick(last + step, {1: {1: fs("a")}})
    assert result.restarted is True
    assert result.ticks_in_window == 1
    assert result.users[1].s is None


def test_exactly_one_period_later_continues_the_window() -> None:
    tracker = DeviceTracker()
    run(tracker, steady(12, {1: fs("a")}))
    result = tracker.observe_tick(T0 + 12 * P, {1: {1: fs("a")}})
    assert result.restarted is False
    assert result.users[1].s == 1


def test_worker_restart_refills_over_ten_minutes() -> None:
    tracker = DeviceTracker()
    run(tracker, steady(20, {1: fs("a", "b", "c")}))
    tracker.reset()
    assert tracker.last_tick is None
    assert tracker.tracked_users == 0
    results = run(tracker, steady(11, {1: fs("a", "b", "c")}), start=T0 + 25 * P)
    assert [r.users[1].s for r in results] == [None] * 10 + [3]
    assert results[0].restarted
    assert tracker.last_tick == T0 + 35 * P


def test_the_period_is_configurable() -> None:
    tracker = DeviceTracker(sustain_minutes=1, period_s=30)  # K = 3 ticks of 30 s
    results = [tracker.observe_tick(T0 + i * 30, {1: {1: fs("a")}}) for i in range(4)]
    assert [r.users[1].s for r in results] == [None, None, 1, 1]
    assert tracker.observe_tick(T0 + 4 * 30 + 1, {1: {1: fs("a")}}).restarted


def test_a_non_integer_tick_instant_is_rejected() -> None:
    tracker = DeviceTracker()
    for bad in (1.5, "100", None, True):
        with pytest.raises(ValueError, match="integer"):
            tracker.observe_tick(bad, {})  # type: ignore[arg-type]


# --- users appearing and leaving -------------------------------------------------------------


def test_users_who_left_have_s_zero_and_are_forgotten_after_k_ticks() -> None:
    tracker = DeviceTracker()
    results = run(tracker, steady(12, {1: fs("a")}) + [{1: {}} for _ in range(13)])
    gone = results[12:]
    assert all(1 not in r.users for r in gone)
    assert all(r.user_tick(1).s == 0 for r in gone)
    assert all(r.user_tick(1).c == 0 for r in gone)
    assert tracker.tracked_users == 0
    # while the user is still in the window the tracker keeps a deque for it
    tracker2 = DeviceTracker()
    run(tracker2, steady(12, {1: fs("a")}) + [{1: {}} for _ in range(10)])
    assert tracker2.tracked_users == 1
    tracker2.observe_tick(T0 + 22 * P, {1: {}})
    assert tracker2.tracked_users == 0


def test_a_user_who_appears_mid_run_has_a_window_of_silence_before() -> None:
    tracker = DeviceTracker()
    results = run(tracker, [{1: {}} for _ in range(30)] + steady(11, {1: fs("a")}))
    ticks = results[30:]
    assert [r.users[1].s for r in ticks[:10]] == [0] * 10  # the empty past is part of the window
    assert ticks[10].users[1].s == 1


def test_a_user_who_returns_after_a_pause_needs_a_full_window_again() -> None:
    tracker = DeviceTracker()
    sets = steady(15, {1: fs("a")}) + [{1: {}}] * 20 + steady(11, {1: fs("a")})
    results = run(tracker, sets)
    tail = results[35:]
    assert [r.users[1].s for r in tail] == [0] * 10 + [1]


def test_a_user_first_seen_before_the_window_is_full_gets_s_none() -> None:
    tracker = DeviceTracker()
    results = run(tracker, [{1: {}}] * 3 + [{1: {1: fs("a")}}] * 3)
    assert results[-1].users[1].s is None
    assert results[-1].users[1].window_counts == {"a": 3}


def test_user_tick_for_an_offline_user() -> None:
    tracker = DeviceTracker()
    warm = run(tracker, steady(12, {1: fs("a")}))[-1]
    row = warm.user_tick(99)
    assert row == UserTick(
        user_id=99,
        c=0,
        s=0,
        s_exact=True,
        partial=False,
        keys={},
        per_node={},
        window_counts={},
    )
    assert warm.user_tick(1) is warm.users[1]
    cold = DeviceTracker().observe_tick(T0, {1: {1: fs("a")}})
    assert cold.user_tick(99).s is None
    assert cold.user_tick(99).s_exact is False


def test_user_tick_offline_row_reflects_partial_ticks() -> None:
    tracker = DeviceTracker()
    ticks: list[NodeSets] = [{1: {}} for _ in range(14)]
    ticks[12] = {1: None}
    results = run(tracker, ticks)
    row = results[12].user_tick(5)
    assert row.partial is True
    assert row.s == 0
    assert row.s_exact is False
    assert results[13].user_tick(5).partial is False
    assert results[13].user_tick(5).s_exact is False  # the failed tick is still in the window


def test_tracked_users_and_reset() -> None:
    tracker = DeviceTracker()
    tracker.observe_tick(T0, {1: {1: fs("a"), 2: fs("b")}})
    assert tracker.tracked_users == 2
    tracker.reset()
    assert tracker.tracked_users == 0
    assert tracker.last_tick is None


# --- hypothesis: the tracker against an independent brute-force oracle ------------------------


def oracle_c(tick: NodeSets, user: int, failed: frozenset[int]) -> int:
    union: set[str] = set()
    for node, users in tick.items():
        if users is None or node in failed:
            continue
        union |= set(users.get(user, frozenset()))
    return len(union)


@st.composite
def schedules(draw: st.DrawFn) -> tuple[int, list[NodeSets], list[frozenset[int]]]:
    """A run of complete ticks plus, per tick, the set of nodes whose poll fails."""
    sustain = draw(st.sampled_from([1, 2, 3, 10]))
    nodes = [1, 2, 3]
    users = [1, 2, 3, 4]
    pool = [f"k{i}" for i in range(6)]
    base = {
        (n, u): frozenset(draw(st.lists(st.sampled_from(pool), max_size=4)))
        for n in nodes
        for u in users
    }
    length = draw(st.integers(1, 40))
    ticks: list[NodeSets] = []
    failures: list[frozenset[int]] = []
    for _ in range(length):
        sets: dict[int, dict[int, frozenset[str]] | None] = {}
        for n in nodes:
            per_user: dict[int, frozenset[str]] = {}
            for u in users:
                drop = draw(st.sampled_from([False] * 9 + [True]))
                per_user[u] = frozenset() if drop else base[(n, u)]
            sets[n] = per_user
        ticks.append(sets)
        failures.append(frozenset(n for n in nodes if draw(st.sampled_from([False] * 6 + [True]))))
    return sustain, ticks, failures


@settings(derandomize=True, max_examples=150, deadline=None)
@given(schedules())
def test_tracker_matches_the_brute_force_oracle_and_failures_never_raise_s(
    schedule: tuple[int, list[NodeSets], list[frozenset[int]]],
) -> None:
    sustain, complete, failures = schedule
    k = sustain * 60 // P + 1
    lossy_input: list[NodeSets] = [
        {n: (None if n in failed else users) for n, users in tick.items()}
        for tick, failed in zip(complete, failures, strict=True)
    ]
    true_tracker = DeviceTracker(sustain_minutes=sustain)
    lossy_tracker = DeviceTracker(sustain_minutes=sustain)
    true_results = run(true_tracker, complete)
    lossy_results = run(lossy_tracker, lossy_input)
    for i, (good, bad) in enumerate(zip(true_results, lossy_results, strict=True)):
        for user in (1, 2, 3, 4):
            window = range(max(0, i - k + 1), i + 1)
            exp_true = [oracle_c(complete[j], user, frozenset()) for j in window]
            exp_lossy = [oracle_c(complete[j], user, failures[j]) for j in window]
            full = i >= k - 1
            for result, expected in ((good, exp_true), (bad, exp_lossy)):
                row = result.user_tick(user)
                assert row.c == expected[-1]
                assert row.s == (min(expected) if full else None)
            # a failed poll never raises c or S
            assert bad.user_tick(user).c <= good.user_tick(user).c
            s_bad, s_good = bad.user_tick(user).s, good.user_tick(user).s
            assert (s_bad is None) == (s_good is None)
            if s_bad is not None and s_good is not None:
                assert s_bad <= s_good
            # S is exact exactly when the window is full and holds no failed tick
            clean = full and not any(failures[j] for j in window)
            assert bad.user_tick(user).s_exact == clean
            if clean:
                assert s_bad == s_good
        assert bad.partial == bool(failures[i])
        assert good.partial is False
        assert bad.window_partial == any(failures[j] for j in range(max(0, i - k + 1), i + 1))


@settings(derandomize=True, max_examples=150, deadline=None)
@given(schedules())
def test_window_counts_match_a_brute_force_count(
    schedule: tuple[int, list[NodeSets], list[frozenset[int]]],
) -> None:
    sustain, complete, _ = schedule
    k = sustain * 60 // P + 1
    results = run(DeviceTracker(sustain_minutes=sustain), complete)
    for i, result in enumerate(results):
        for user, row in result.users.items():
            expected: dict[str, int] = {}
            for j in range(max(0, i - k + 1), i + 1):
                union: set[str] = set()
                for users in complete[j].values():
                    assert users is not None
                    union |= set(users.get(user, frozenset()))
                for key in union:
                    expected[key] = expected.get(key, 0) + 1
            assert row.window_counts == expected
            assert set(row.keys) == {key for key, count in expected.items() if key in row.keys}
            assert row.c == len(row.keys)
            assert sum(row.per_node.values()) >= row.c


# --- from raw telemt addresses to sustained devices --------------------------------------------


def test_raw_addresses_become_devices_through_normalisation_grouping_and_exclusion() -> None:
    excluded = normalize_excluded(["198.51.100.9"])  # a mirror: its address is not a device
    node1 = classify_ips(["203.0.113.5", "::ffff:203.0.113.5"], excluded=excluded)
    node2 = classify_ips(
        [
            "203.0.113.5",  # the same phone on the second node
            "2001:db8:0:1::1",  # IPv6 privacy addresses of one /64 are one device
            "2001:db8:0:1:ffff::2",
            "198.51.100.9",  # PROXY protocol not working on the mirror
            "junk",
        ],
        excluded=excluded,
    )
    assert node1.keys == {"203.0.113.5"}
    assert node2.keys == {"203.0.113.5", "2001:db8:0:1::/64"}
    assert node2.excluded_seen == {"198.51.100.9"}
    assert (node1.invalid, node2.invalid) == (0, 1)
    tracker = DeviceTracker()
    results = run(tracker, [{1: {7: node1.keys}, 2: {7: node2.keys}} for _ in range(11)])
    last = results[-1].users[7]
    assert (last.c, last.s) == (2, 2)
    assert last.keys == {"203.0.113.5": (1, 2), "2001:db8:0:1::/64": (2,)}


def test_a_user_seen_only_from_the_mirror_address_has_no_devices() -> None:
    excluded = normalize_excluded(["198.51.100.9"])
    only_mirror = classify_ips(["198.51.100.9"], excluded=excluded)
    result = DeviceTracker().observe_tick(T0, {1: {7: only_mirror.keys}})
    assert result.users == {}
    assert only_mirror.excluded_seen == {"198.51.100.9"}
