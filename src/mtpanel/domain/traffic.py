"""Traffic deltas from telemt's cumulative ``total_octets`` (design section 6.5). Pure.

``total_octets`` (``/v1/users``) is the per-user sum of octets in both directions since the
*current process generation* began. It is reset (to zero) only

* on a process restart: ``process_started_at`` changes;
* after 24 hours without a connection or activity of that user (telemt evicts the user's stats);
* on a generational reload (``/v1/system/reload``), which the panel never triggers.

API mutations (hot reload, growth of ``config_reload_count``) do **not** reset it, so the panel
turns the counter into per-interval deltas with a cursor per ``(node, user)``:
``TrafficCursor(last_octets, process_started_at)``.

:func:`octet_delta` is the exact rule of design 6.5, in four branches:

1. no cursor and the node's recorded generation is the current one
   (``nodes.traffic_proc_started_at`` equals ``proc_started``): a *new user in a known
   generation*, everything counted so far happened under our watch: ``cur``;
2. no cursor and the generation is unknown or different: the first sample after the panel began
   to watch (or the first after a restart that the cursor never saw): ``0``. Counting ``cur`` here
   would book the whole history of the process as one interval's traffic;
3. the cursor is from another process generation: the counter restarted from zero: ``cur``;
4. same generation: ``cur - last`` if the counter did not go down, else (an idle reset) ``cur``.

The loss on a reset is at most one interval (5 minutes): a documented lower bound.

:func:`apply_octet_deltas` applies the rule to a whole ``/v1/users`` listing. The listing is
bracketed by two ``/v1/system/info`` calls; if the process started at different instants in the
two, the node restarted *during* the sample and the numbers mix two generations, so the whole
sample is discarded (no deltas, no cursor changes). Nothing is lost by that: counters are
cumulative, the next sample sees the full value.

The deltas are valid only if the cursors it was given are the committed ones; the database layer
(:func:`mtpanel.domain.tick_writer.record_traffic`) reads the cursors, computes and writes in one
transaction.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import NamedTuple

__all__ = ["TrafficCursor", "TrafficSample", "apply_octet_deltas", "octet_delta"]


@dataclass(frozen=True, slots=True)
class TrafficCursor:
    """The last ``total_octets`` seen for one ``(node, user)`` and the process it belongs to."""

    last_octets: int
    process_started_at: int


class TrafficSample(NamedTuple):
    """The result of :func:`apply_octet_deltas`.

    ``deltas`` maps every user of the listing to its non-negative traffic since the previous
    sample (``0`` included), ``new_cursors`` holds the cursor to store for each of them, and
    ``discarded`` is true when the sample was thrown away (both mappings are then empty).
    """

    deltas: dict[int, int]
    new_cursors: dict[int, TrafficCursor]
    discarded: bool


def octet_delta(
    cur: int,
    cursor: TrafficCursor | None,
    proc_started: int,
    node_traffic_proc_started: int | None,
) -> int:
    """Bytes transferred since ``cursor`` (design 6.5; see the module docstring).

    ``cur`` is the user's ``total_octets`` now, ``proc_started`` the node's current
    ``process_started_at_epoch_secs`` and ``node_traffic_proc_started`` the process start recorded
    after the node's last successful sample (``None`` before any). The result is never negative.
    Raises ``ValueError`` for a negative ``cur`` (octets are unsigned).
    """
    if cur < 0:
        raise ValueError(f"total_octets must not be negative, got {cur}")
    if cursor is None:
        return cur if node_traffic_proc_started == proc_started else 0
    if proc_started != cursor.process_started_at:
        return cur
    return cur - cursor.last_octets if cur >= cursor.last_octets else cur


def apply_octet_deltas(
    users: Mapping[int, int],
    cursors: Mapping[int, TrafficCursor],
    *,
    proc_started_before: int,
    proc_started_after: int,
    node_traffic_proc_started: int | None,
) -> TrafficSample:
    """Apply :func:`octet_delta` to a whole ``/v1/users`` listing of one node.

    ``users`` maps ``user_id`` to ``total_octets`` (the caller maps names to ids and drops names
    it does not know); ``cursors`` are the stored cursors of this node; ``proc_started_before``
    and ``proc_started_after`` are ``process_started_at`` from the ``system/info`` calls before
    and after the listing. A user that is in ``cursors`` but not in ``users`` keeps its cursor (it
    is simply not in ``new_cursors``). Raises ``ValueError`` for a negative counter.
    """
    if proc_started_before != proc_started_after:
        return TrafficSample({}, {}, True)
    deltas: dict[int, int] = {}
    new_cursors: dict[int, TrafficCursor] = {}
    for user_id, cur in users.items():
        deltas[user_id] = octet_delta(
            cur, cursors.get(user_id), proc_started_before, node_traffic_proc_started
        )
        new_cursors[user_id] = TrafficCursor(
            last_octets=cur, process_started_at=proc_started_before
        )
    return TrafficSample(deltas, new_cursors, False)
