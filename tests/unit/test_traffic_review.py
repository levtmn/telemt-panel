"""Reviewer's checks of the traffic delta rules (design 6.5): value objects and an oracle."""

from __future__ import annotations

import dataclasses

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.traffic import TrafficCursor, TrafficSample, apply_octet_deltas, octet_delta


def test_the_cursor_is_an_immutable_slotted_value() -> None:
    cursor = TrafficCursor(last_octets=5, process_started_at=7)
    with pytest.raises(dataclasses.FrozenInstanceError):
        cursor.last_octets = 6  # type: ignore[misc]
    assert not hasattr(cursor, "__dict__")
    assert cursor == TrafficCursor(5, 7)
    assert hash(cursor) == hash(TrafficCursor(5, 7))


def test_the_sample_marks_a_discard_and_a_normal_result_differently() -> None:
    kept = apply_octet_deltas(
        {1: 10}, {}, proc_started_before=9, proc_started_after=9, node_traffic_proc_started=None
    )
    dropped = apply_octet_deltas(
        {1: 10}, {}, proc_started_before=9, proc_started_after=10, node_traffic_proc_started=None
    )
    assert isinstance(kept, TrafficSample)
    assert (kept.discarded, dropped.discarded) == (False, True)
    assert dropped.deltas == {}
    assert dropped.new_cursors == {}


def test_stored_cursors_carry_the_process_start_of_the_sample() -> None:
    sample = apply_octet_deltas(
        {1: 10, 2: 0},
        {1: TrafficCursor(4, 100)},
        proc_started_before=100,
        proc_started_after=100,
        node_traffic_proc_started=100,
    )
    assert sample.deltas == {1: 6, 2: 0}
    assert sample.new_cursors == {1: TrafficCursor(10, 100), 2: TrafficCursor(0, 100)}


@settings(derandomize=True, max_examples=300, deadline=None)
@given(
    events=st.lists(
        st.tuples(
            st.sampled_from(["grow", "idle", "restart", "quiet"]),
            st.integers(0, 10_000),
        ),
        min_size=1,
        max_size=40,
    )
)
def test_the_panel_never_counts_more_than_telemt_carried_and_loses_at_most_the_reset_interval(
    events: list[tuple[str, int]],
) -> None:
    """A telemt simulation: ``grow`` adds bytes, ``idle`` and ``restart`` reset the counter first.

    ``true_total`` is what really flowed. The panel's sum of deltas must never exceed it (the
    documented lower bound), and a run without any reset loses nothing at all.
    """
    proc = 1_000
    counter = 0
    true_total = 0
    counted = 0
    cursors: dict[int, TrafficCursor] = {}
    node_proc: int | None = proc  # the node generation is known from the start
    for kind, amount in events:
        flowed = 0
        if kind == "restart":
            proc += 1
            counter = 0
        elif kind == "idle":
            counter = 0
        if kind != "quiet":
            counter += amount
            flowed = amount
        true_total += flowed
        sample = apply_octet_deltas(
            {1: counter},
            cursors,
            proc_started_before=proc,
            proc_started_after=proc,
            node_traffic_proc_started=node_proc,
        )
        delta = sample.deltas[1]
        assert 0 <= delta <= counter
        counted += delta
        cursors.update(sample.new_cursors)
        node_proc = proc
        assert counted <= true_total
    # a run without any reset loses nothing at all
    if all(kind in ("grow", "quiet") for kind, _ in events):
        assert counted == true_total


@pytest.mark.parametrize(
    ("cur", "cursor_octets", "expected"),
    [(0, 0, 0), (1, 0, 1), (5, 5, 0), (4, 5, 4), (6, 5, 1), (2**40, 2**40 - 1, 1)],
)
def test_same_generation_branch_on_the_boundaries(
    cur: int, cursor_octets: int, expected: int
) -> None:
    cursor = TrafficCursor(cursor_octets, 50)
    assert octet_delta(cur, cursor, 50, 50) == expected
    assert octet_delta(cur, cursor, 50, None) == expected  # the node generation is irrelevant
