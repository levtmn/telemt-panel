"""Hypothesis: a missed poll can never make the sustained value S (or the count c) rise.

Design 6.3: a failed poll contributes the empty set and the tick is partial, so every value
computed from a lossy run is a lower bound of the value computed from the same world without
failures. The property runs the *real* fast poller against two fake nodes twice (once clean, once
with a random failure schedule per node and tick) on two fresh databases and compares ``user_live``
tick by tick. It sits on top of the unit-level properties of ``DeviceTracker``.
"""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mtpanel.db.engine import make_engine, make_sessionmaker
from mtpanel.timeutil import FakeClock
from tests.integration.fake_telemt.node import make_node
from tests.integration.worker_poller.support import T0, Fleet

TICKS = 14
#: The window covers K = 11 ticks, so S exists from the 11th tick (index 10) on.
TICKS_TO_WARM = 10
IPS = ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"]
NODES = ("node-a", "node-b")

PROP = settings(
    max_examples=10,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow],
)

# presence[node][tick] -> the addresses of the user on that node at that tick (arbitrary worlds)
presence_strategy = st.fixed_dictionaries(
    {
        node: st.lists(
            st.lists(st.sampled_from(IPS), max_size=4, unique=True), min_size=TICKS, max_size=TICKS
        )
        for node in NODES
    }
)
stable_strategy = st.fixed_dictionaries(
    {node: st.lists(st.sampled_from(IPS), min_size=1, max_size=3, unique=True) for node in NODES}
)
drops_strategy = st.fixed_dictionaries(
    {node: st.lists(st.booleans(), min_size=TICKS, max_size=TICKS) for node in NODES}
)
failures_strategy = st.fixed_dictionaries(
    {node: st.lists(st.booleans(), min_size=TICKS, max_size=TICKS) for node in NODES}
)

Row = tuple[int, int | None] | None


async def observe_run(
    template: Path,
    workdir: Path,
    name: str,
    ips: dict[str, list[list[str]]],
    failures: dict[str, list[bool]] | None,
) -> list[Row]:
    """Per tick: ``(ip_count, sustained)`` of alice's ``user_live`` row, ``None`` without a row."""
    path = workdir / f"{name}.db"
    shutil.copy(template, path)
    engine = make_engine(path)
    clock = FakeClock(T0)
    fleet = Fleet(make_sessionmaker(engine), clock, lambda n, **kw: make_node(n, clock, **kw))
    try:
        for node in NODES:
            await fleet.add_node(node)
        await fleet.add_user("alice", devices=2)
        poller = fleet.fast(node_timeout_s=5.0)
        seen: list[Row] = []
        for tick in range(TICKS):
            for node in NODES:
                fleet.nodes[node].state.set_active_ips("alice", ips[node][tick])
                plan = fleet.nodes[node].failures
                plan.clear()
                if failures is not None and failures[node][tick]:
                    plan.down()
            if tick:
                clock.advance(60)
            await poller.run_tick()
            rows = await fleet.rows("SELECT ip_count, sustained, ts FROM user_live")
            fresh = [r for r in rows if r["ts"] == T0 + 60 * tick]
            seen.append(None if not fresh else (fresh[0]["ip_count"], fresh[0]["sustained"]))
        return seen
    finally:
        for node in fleet.nodes.values():
            await node.aclose()
        await fleet.aclose()
        await engine.dispose()


def effective(row: Row, tick: int) -> tuple[int, int | None]:
    """``(c, S)`` of a tick; no row means offline: c = 0 and S = 0 once the window is full."""
    warm = tick >= TICKS_TO_WARM
    if row is None:
        return 0, 0 if warm else None
    return row[0], row[1]


def assert_lower_bound(clean: list[Row], lossy: list[Row]) -> None:
    assert len(clean) == len(lossy) == TICKS
    for tick, (c_row, f_row) in enumerate(zip(clean, lossy, strict=True)):
        c, c_s = effective(c_row, tick)
        f, f_s = effective(f_row, tick)
        assert f <= c, f"c rose at tick {tick}: {f} > {c}"
        if tick < TICKS_TO_WARM:
            assert (c_s, f_s) == (None, None)
        else:
            assert c_s is not None
            assert f_s is not None
            assert f_s <= c_s, f"S rose at tick {tick}: {f_s} > {c_s}"


@PROP
@given(stable=stable_strategy, drops=drops_strategy, failures=failures_strategy)
def test_a_missed_poll_never_raises_the_sustained_value(
    template_db: Path,
    tmp_path_factory: pytest.TempPathFactory,
    stable: dict[str, list[str]],
    drops: dict[str, list[bool]],
    failures: dict[str, list[bool]],
) -> None:
    workdir = tmp_path_factory.mktemp("prop")
    # a world where each node has addresses that are mostly there (random single-tick drops), so
    # that S is usually positive and the property is not vacuous
    world = {
        node: [
            [ip for ip in stable[node] if not (drops[node][t] and ip == stable[node][0])]
            for t in range(TICKS)
        ]
        for node in NODES
    }

    async def both() -> tuple[list[Row], list[Row]]:
        clean = await observe_run(template_db, workdir, "clean", world, None)
        lossy = await observe_run(template_db, workdir, "lossy", world, failures)
        return clean, lossy

    assert_lower_bound(*asyncio.run(both()))


@PROP
@given(presence=presence_strategy, failures=failures_strategy)
def test_a_missed_poll_never_raises_the_count_in_arbitrary_worlds(
    template_db: Path,
    tmp_path_factory: pytest.TempPathFactory,
    presence: dict[str, list[list[str]]],
    failures: dict[str, list[bool]],
) -> None:
    workdir = tmp_path_factory.mktemp("prop")

    async def both() -> tuple[list[Row], list[Row]]:
        clean = await observe_run(template_db, workdir, "clean", presence, None)
        lossy = await observe_run(template_db, workdir, "lossy", presence, failures)
        return clean, lossy

    assert_lower_bound(*asyncio.run(both()))


def test_the_property_is_not_vacuous_a_clean_world_reaches_a_positive_sustained_value(
    template_db: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    workdir = tmp_path_factory.mktemp("prop")
    world = {node: [["203.0.113.1", "203.0.113.2"]] * TICKS for node in NODES}
    clean = asyncio.run(observe_run(template_db, workdir, "clean", world, None))
    assert clean[-1] == (2, 2)
    lossy_all = {node: [True] * TICKS for node in NODES}
    lossy = asyncio.run(observe_run(template_db, workdir, "lossy", world, lossy_all))
    assert lossy == [None] * TICKS  # nothing answered: nothing recorded, nothing invented
    one = {NODES[0]: [t % 2 == 0 for t in range(TICKS)], NODES[1]: [False] * TICKS}
    flaky = asyncio.run(observe_run(template_db, workdir, "lossy", world, one))
    assert flaky[-1] is not None
    assert flaky[-1][0] <= 2
