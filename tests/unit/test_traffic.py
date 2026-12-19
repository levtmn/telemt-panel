"""``octet_delta`` and ``apply_octet_deltas`` (design 6.5), pure."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.traffic import (
    TrafficCursor,
    TrafficSample,
    apply_octet_deltas,
    octet_delta,
)

P1 = 1_700_000_000  # process_started_at of the first process
P2 = 1_700_086_400  # the process after a restart


def cur(last: int, proc: int = P1) -> TrafficCursor:
    return TrafficCursor(last_octets=last, process_started_at=proc)


# --- octet_delta: every branch of the design table -----------------------------------------


@pytest.mark.parametrize(
    ("label", "now", "cursor", "proc", "node_proc", "expected"),
    [
        # no cursor, node generation known and current: a new user in a known generation
        ("new user, known generation", 5_000, None, P1, P1, 5_000),
        ("new user, known generation, zero", 0, None, P1, P1, 0),
        # no cursor, node generation unknown (first sample ever) or different: count nothing
        ("first sample ever", 5_000, None, P1, None, 0),
        ("no cursor, other generation", 5_000, None, P2, P1, 0),
        # a cursor from another process: the counter restarted from zero
        ("restart", 700, cur(9_000, P1), P2, P1, 700),
        ("restart, counter higher than before", 99_000, cur(9_000, P1), P2, P2, 99_000),
        ("restart, zero", 0, cur(9_000, P1), P2, P1, 0),
        # same process: growth
        ("growth", 1_500, cur(1_000), P1, P1, 500),
        ("growth, node generation unknown", 1_500, cur(1_000), P1, None, 500),
        # same process, equal: nothing moved
        ("equal", 1_000, cur(1_000), P1, P1, 0),
        ("equal, zero", 0, cur(0), P1, P1, 0),
        # same process, the counter went down: the 24 h idle eviction reset it
        ("idle reset", 300, cur(1_000), P1, P1, 300),
        ("idle reset to zero", 0, cur(1_000), P1, P1, 0),
        ("one below the cursor", 999, cur(1_000), P1, P1, 999),
        ("one above the cursor", 1_001, cur(1_000), P1, P1, 1),
        # large u64 values stay exact
        ("u64 growth", 2**64 - 1, cur(2**64 - 11), P1, P1, 10),
    ],
)
def test_octet_delta_table(
    label: str,
    now: int,
    cursor: TrafficCursor | None,
    proc: int,
    node_proc: int | None,
    expected: int,
) -> None:
    assert octet_delta(now, cursor, proc, node_proc) == expected, label


def test_octet_delta_ignores_the_node_generation_when_a_cursor_exists() -> None:
    # The node-level generation only matters for users without a cursor.
    assert octet_delta(1_500, cur(1_000), P1, P2) == 500
    assert octet_delta(1_500, cur(1_000), P1, None) == 500
    assert octet_delta(700, cur(9_000, P1), P2, P1) == 700


@pytest.mark.parametrize("negative", [-1, -(2**63)])
def test_octet_delta_rejects_a_negative_counter(negative: int) -> None:
    with pytest.raises(ValueError, match="must not be negative"):
        octet_delta(negative, None, P1, P1)
    with pytest.raises(ValueError, match="must not be negative"):
        octet_delta(negative, cur(5), P1, P1)


@settings(derandomize=True, max_examples=300)
@given(
    now=st.integers(0, 2**64 - 1),
    last=st.integers(0, 2**64 - 1),
    same_proc=st.booleans(),
    has_cursor=st.booleans(),
    node_proc=st.sampled_from([None, P1, P2]),
)
def test_octet_delta_is_never_negative_and_never_exceeds_the_counter(
    now: int, last: int, same_proc: bool, has_cursor: bool, node_proc: int | None
) -> None:
    cursor = cur(last, P1 if same_proc else P2) if has_cursor else None
    delta = octet_delta(now, cursor, P1, node_proc)
    assert 0 <= delta <= now


# --- apply_octet_deltas ---------------------------------------------------------------------


def test_first_sample_of_a_node_counts_nothing_but_stores_every_cursor() -> None:
    sample = apply_octet_deltas(
        {1: 5_000, 2: 0, 3: 123},
        {},
        proc_started_before=P1,
        proc_started_after=P1,
        node_traffic_proc_started=None,
    )
    assert sample.discarded is False
    assert sample.deltas == {1: 0, 2: 0, 3: 0}
    assert sample.new_cursors == {1: cur(5_000), 2: cur(0), 3: cur(123)}


def test_mixed_listing_uses_the_right_branch_per_user() -> None:
    sample = apply_octet_deltas(
        {
            1: 1_500,  # growth
            2: 300,  # idle reset
            3: 1_000,  # unchanged
            4: 777,  # new user in the known generation
            5: 50,  # cursor of the previous process: restart
        },
        {1: cur(1_000), 2: cur(1_000), 3: cur(1_000), 5: cur(9_000, P2)},
        proc_started_before=P1,
        proc_started_after=P1,
        node_traffic_proc_started=P1,
    )
    assert sample.deltas == {1: 500, 2: 300, 3: 0, 4: 777, 5: 50}
    assert sample.new_cursors == {
        1: cur(1_500),
        2: cur(300),
        3: cur(1_000),
        4: cur(777),
        5: cur(50),
    }
    assert sample.discarded is False


def test_a_process_change_between_the_two_system_info_calls_discards_the_sample() -> None:
    sample = apply_octet_deltas(
        {1: 1_500, 2: 10},
        {1: cur(1_000)},
        proc_started_before=P1,
        proc_started_after=P2,
        node_traffic_proc_started=P1,
    )
    assert sample == TrafficSample({}, {}, True)
    assert sample.discarded is True
    assert sample.deltas == {}
    assert sample.new_cursors == {}


def test_discard_applies_even_for_a_tiny_difference() -> None:
    sample = apply_octet_deltas(
        {1: 1},
        {},
        proc_started_before=P1,
        proc_started_after=P1 + 1,
        node_traffic_proc_started=P1,
    )
    assert sample.discarded is True


def test_the_sample_unpacks_as_three_values() -> None:
    deltas, new_cursors, discarded = apply_octet_deltas(
        {1: 10},
        {1: cur(4)},
        proc_started_before=P1,
        proc_started_after=P1,
        node_traffic_proc_started=P1,
    )
    assert (deltas, new_cursors, discarded) == ({1: 6}, {1: cur(10)}, False)


def test_a_restart_after_the_sample_is_the_next_samples_business() -> None:
    first = apply_octet_deltas(
        {1: 1_000},
        {1: cur(400)},
        proc_started_before=P1,
        proc_started_after=P1,
        node_traffic_proc_started=P1,
    )
    assert first.deltas == {1: 600}
    # the node restarts; the next sample sees the new process on both calls
    second = apply_octet_deltas(
        {1: 120},
        first.new_cursors,
        proc_started_before=P2,
        proc_started_after=P2,
        node_traffic_proc_started=P1,
    )
    assert second.deltas == {1: 120}
    assert second.new_cursors == {1: cur(120, P2)}


def test_users_missing_from_the_listing_keep_their_cursors() -> None:
    sample = apply_octet_deltas(
        {1: 10},
        {1: cur(5), 2: cur(99)},
        proc_started_before=P1,
        proc_started_after=P1,
        node_traffic_proc_started=P1,
    )
    assert set(sample.new_cursors) == {1}
    assert set(sample.deltas) == {1}


def test_an_empty_listing_is_a_valid_sample() -> None:
    sample = apply_octet_deltas(
        {}, {1: cur(5)}, proc_started_before=P1, proc_started_after=P1, node_traffic_proc_started=P1
    )
    assert sample == TrafficSample({}, {}, False)


def test_a_negative_counter_in_the_listing_raises() -> None:
    with pytest.raises(ValueError, match="must not be negative"):
        apply_octet_deltas(
            {1: -5},
            {},
            proc_started_before=P1,
            proc_started_after=P1,
            node_traffic_proc_started=P1,
        )


def test_a_hot_reload_changes_nothing_but_the_counter_growth() -> None:
    # An API mutation (config_reload_count grows) leaves total_octets and the process alone:
    # equal samples give zero, there is no spike and no negative delta.
    cursors = {1: cur(10_000), 2: cur(0)}
    sample = apply_octet_deltas(
        {1: 10_000, 2: 0},
        cursors,
        proc_started_before=P1,
        proc_started_after=P1,
        node_traffic_proc_started=P1,
    )
    assert sample.deltas == {1: 0, 2: 0}


# --- a simulation against the real counter semantics ---------------------------------------


@settings(derandomize=True, max_examples=200)
@given(
    steps=st.lists(
        st.tuples(
            st.sampled_from(["traffic", "restart", "idle_reset", "none"]),
            st.integers(0, 10_000),
        ),
        min_size=1,
        max_size=40,
    )
)
def test_simulated_counter_never_goes_negative_and_never_overcounts(
    steps: list[tuple[str, int]],
) -> None:
    """Run a node through traffic, restarts and idle resets and sample it every step."""
    proc = P1
    counter = 0  # telemt's total_octets of one user
    true_total = 0  # bytes that really moved after the panel began to watch
    counted = 0
    cursors: dict[int, TrafficCursor] = {}
    node_proc: int | None = None
    watching = False
    for kind, amount in steps:
        if kind == "traffic":
            counter += amount
            if watching:
                true_total += amount
        elif kind == "restart":
            proc += 1000
            counter = 0
        elif kind == "idle_reset":
            counter = 0
        sample = apply_octet_deltas(
            {1: counter},
            cursors,
            proc_started_before=proc,
            proc_started_after=proc,
            node_traffic_proc_started=node_proc,
        )
        assert sample.discarded is False
        delta = sample.deltas[1]
        assert delta >= 0
        counted += delta
        cursors.update(sample.new_cursors)
        node_proc = proc
        watching = True
    assert counted <= true_total  # a documented lower bound: a reset loses at most one interval


@settings(derandomize=True, max_examples=100)
@given(growth=st.lists(st.integers(0, 5_000), min_size=1, max_size=30))
def test_without_resets_the_deltas_add_up_exactly(growth: list[int]) -> None:
    counter = 777  # traffic that happened before the panel began to watch
    cursors: dict[int, TrafficCursor] = {}
    node_proc: int | None = None
    counted = 0
    for step in [0, *growth]:
        counter += step
        sample = apply_octet_deltas(
            {1: counter},
            cursors,
            proc_started_before=P1,
            proc_started_after=P1,
            node_traffic_proc_started=node_proc,
        )
        counted += sample.deltas[1]
        cursors.update(sample.new_cursors)
        node_proc = P1
    assert counted == sum(growth)
