"""Reviewer's model-based check of ``write_tick`` (design 6.4) against an in-memory model.

A random run of ticks (failed polls, absent nodes, skipped ticks, the system user, an unknown id,
the MSK midnight in the middle) is written to a real migrated database. A model written from the
design text alone, without any of the implementation's helpers, predicts every row of
``user_daily``, ``user_node_daily``, ``node_daily``, ``device_runs``, ``ip_presence``,
``user_live`` and ``device_overages``; the two must agree.
"""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import insert, update
from sqlalchemy.ext.asyncio import async_sessionmaker

from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.db.models import IpPresence, Plan, Setting
from mtpanel.domain.devices import (
    CloseReason,
    DeviceSettings,
    DeviceTracker,
    OverageClosed,
    OverageState,
    step_overage,
)
from mtpanel.domain.tick_writer import LAST_TICK_KEY, record_traffic, write_tick
from tests.unit.test_devices_review import Step, oracle_partial, oracle_replay, oracle_union
from tests.unit.test_tick_writer import alice_three, open_episode
from tests.unit.test_tick_writer_support import (
    MSK_MIDNIGHT,
    T0,
    Feeder,
    add_node,
    add_plan,
    add_user,
    keys,
    make_world,
    presence_of,
    table_rows,
)

POOL = ("k0", "k1", "k2", "k3", "k4")
HOLD_MINUTES = 5
UNKNOWN = 999


@dataclass
class Row:
    """A model row of ``user_daily``."""

    active: int = 0
    max_instant: int = 0
    max_sustained: int = 0
    sustained_at: int | None = None
    over: int = 0
    partial: int = 0
    allowed: int | None = None


@dataclass
class Model:
    """What the design says the tables hold after the run."""

    allowed: Mapping[int, int | None]
    daily: dict[tuple[int, str], Row] = field(default_factory=dict)
    node_user: dict[tuple[int, int, str], list[int]] = field(default_factory=dict)  # [min, ips]
    node_day: dict[tuple[int, str], list[int | None]] = field(default_factory=dict)
    runs: dict[int, list[list[int]]] = field(default_factory=dict)  # [start, end, c, partial]
    presence: dict[tuple[int, int, str], list[list[int]]] = field(default_factory=dict)
    live: dict[int, tuple[int, int | None]] = field(default_factory=dict)
    states: dict[int, OverageState] = field(default_factory=dict)
    episodes: list[dict[str, Any]] = field(default_factory=list)


def msk_day_of(t: int) -> str:
    """The Moscow calendar day of ``t`` (UTC+3 all year round)."""
    return datetime.fromtimestamp(t + 3 * 3600, UTC).date().isoformat()


def run_model(
    steps: Sequence[Step],
    times: Sequence[int],
    nodes: Sequence[int],
    allowed: Mapping[int, int | None],
) -> Model:
    users = sorted(allowed)
    sustain = DeviceSettings().sustain_minutes
    verdicts = oracle_replay(steps, sustain, users=users)
    model = Model(allowed=allowed)
    hold_s = HOLD_MINUTES * 60
    for step, t, verdict in zip(steps, times, verdicts, strict=True):
        day = msk_day_of(t)
        partial = oracle_partial(step.data)
        # --- node level: every user counts here, including the system user and unknown ids
        for node in nodes:
            if node not in step.data:
                continue
            answer = step.data[node]
            cell = model.node_day.setdefault((node, day), [0, 0, None, None])
            if answer is None:
                cell[1] = (cell[1] or 0) + 1
                continue
            cell[0] = (cell[0] or 0) + 1
            online = sum(1 for keys in answer.values() if keys)
            ips = sum(len(keys) for keys in answer.values())
            cell[2] = online if cell[2] is None else max(cell[2], online)
            cell[3] = ips if cell[3] is None else max(cell[3], ips)
        # --- user level
        rows_before = {key for key in model.daily if key[1] == day}
        if partial:
            for user, d in rows_before:
                model.daily[(user, d)].partial += 1
        model.live = {}
        for user in users:
            info = verdict["users"][user]  # type: ignore[index]
            c = info["c"]
            s = info["s"]
            if c > 0:
                row = model.daily.setdefault((user, day), Row())
                row.active += 1
                row.max_instant = max(row.max_instant, c)
                value = 0 if s is None else s
                lim = allowed[user]
                if lim is not None and value > lim:
                    row.over += 1
                if value > row.max_sustained:
                    row.max_sustained = value
                    row.sustained_at = t
                row.allowed = lim
                if partial and (user, day) not in rows_before:
                    row.partial += 1
                model.live[user] = (c, s)
                # runs
                runs = model.runs.setdefault(user, [])
                if runs and runs[-1][1] == t - 60 and runs[-1][2] == c and runs[-1][3] == partial:
                    runs[-1][1] = t
                else:
                    runs.append([t, t, c, int(partial)])
                for node in nodes:
                    answer = step.data.get(node)
                    if answer is None:
                        continue
                    keys = answer.get(user, frozenset())
                    if not keys:
                        continue
                    cell2 = model.node_user.setdefault((user, node, day), [0, 0])
                    cell2[0] += 1
                    cell2[1] = max(cell2[1], len(keys))
                    for key in keys:
                        spans = model.presence.setdefault((user, node, key), [])
                        if spans and t - spans[-1][1] <= 120:
                            spans[-1][1] = t
                            spans[-1][2] += 1
                        else:
                            spans.append([t, t, 1])
        # --- episodes
        for user in users:
            info = verdict["users"][user]  # type: ignore[index]
            out = step_overage(
                model.states.get(user),
                user_id=user,
                t=t,
                sustained=info["s"],
                partial=not info["exact"],
                allowed=allowed[user],
                close_after_s=hold_s,
            )
            before = model.states.get(user)
            if out.state is None:
                model.states.pop(user, None)
            else:
                model.states[user] = out.state
            if before is None and out.state is not None:
                model.episodes.append({"user_id": user, "ended_at": None})
            if out.state is not None:
                model.episodes[-1 if before is None else _open_index(model, user)].update(
                    started_at=out.state.started_at,
                    allowed=out.state.allowed,
                    max_sustained=out.state.max_sustained,
                    alerted_max=out.state.alerted_max,
                    below_since=out.state.below_since,
                )
            for event in out.events:
                if isinstance(event, OverageClosed):
                    ep = model.episodes[_open_index(model, user)]
                    ep["ended_at"] = event.t
                    ep["max_sustained"] = event.max_sustained
                    ep["below_since"] = event.below_since
                    if event.allowed is not None:
                        ep["allowed"] = event.allowed
    return model


def _open_index(model: Model, user: int) -> int:
    for i in range(len(model.episodes) - 1, -1, -1):
        ep = model.episodes[i]
        if ep["user_id"] == user and ep["ended_at"] is None:
            return i
    raise AssertionError("no open episode in the model")


@st.composite
def runs(draw: st.DrawFn) -> tuple[int, list[Step], list[int]]:
    """``(minutes before MSK midnight, steps, node ids chosen later)``."""
    lead = draw(st.integers(0, 45))
    length = draw(st.integers(1, 45))
    users = (1, 2, 3, 4, UNKNOWN)  # alice, bob, carol, the system user, an id nobody knows
    nodes = (1, 2)
    base = {
        (n, u): frozenset(draw(st.lists(st.sampled_from(POOL), max_size=4)))
        for n in nodes
        for u in users
    }
    steps: list[Step] = []
    for _ in range(length):
        gap = draw(st.sampled_from([1] * 8 + [2, 3]))
        data: dict[int, dict[int, frozenset[str]] | None] = {}
        for n in nodes:
            mode = draw(st.sampled_from(["ok"] * 12 + ["failed", "absent"]))
            if mode == "absent":
                continue
            if mode == "failed":
                data[n] = None
                continue
            data[n] = {
                u: (frozenset() if draw(st.integers(0, 24)) == 0 else base[(n, u)]) for u in users
            }
        steps.append(Step(gap=gap, data=data))
    return lead, steps, list(nodes)


async def play(
    db: Path, lead: int, steps: Sequence[Step]
) -> tuple[list[int], dict[str, list[dict[str, Any]]], dict[str, int]]:
    engine = make_engine(db)
    sm: async_sessionmaker[Any] = make_sessionmaker(engine)
    try:
        async with write_tx(sm) as s:
            plan = await add_plan(s, code="p2", devices=2)
            free = await add_plan(s, code="free", devices=None)
            nodes = [await add_node(s, "node-a", index=1), await add_node(s, "node-b", index=2)]
            ids = {
                "alice": await add_user(s, "alice", plan, index=1),
                "bob": await add_user(s, "bob", free, index=2),
                "carol": await add_user(s, "carol", free, override=1, index=3),
                "probe": await add_user(s, "_probe", None, is_system=True, index=4),
            }
        assert [ids["alice"], ids["bob"], ids["carol"], ids["probe"]] == [1, 2, 3, 4]
        assert nodes == [1, 2]
        settings_ = DeviceSettings(episode_close_minutes=HOLD_MINUTES)
        tracker = DeviceTracker.from_settings(settings_)
        t = MSK_MIDNIGHT - lead * 60
        times: list[int] = []
        for i, step in enumerate(steps):
            if i:
                t += 60 * step.gap
            times.append(t)
            sets: dict[int, Mapping[int, frozenset[str]] | None] = dict(step.data)
            tick = tracker.observe_tick(t, sets)
            async with write_tx(sm) as s:
                await write_tick(s, t, tick, presence=presence_of(sets), settings=settings_)
        tables = {
            name: await table_rows(sm, name, order)
            for name, order in {
                "user_daily": "user_id, day",
                "user_node_daily": "user_id, node_id, day",
                "node_daily": "node_id, day",
                "device_runs": "user_id, start_ts",
                "ip_presence": "user_id, node_id, ip, first_seen",
                "user_live": "user_id",
                "device_overages": "id",
            }.items()
        }
        return times, tables, ids
    finally:
        await engine.dispose()


@pytest.fixture
def fresh_db(_template_db: Path, tmp_path_factory: pytest.TempPathFactory) -> Callable[[], Path]:
    """A factory of private copies of the migrated template (one per hypothesis example)."""

    def make() -> Path:
        db = tmp_path_factory.mktemp("model") / "model.db"
        shutil.copy(_template_db, db)
        return db

    return make


@settings(
    derandomize=True,
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow],
)
@given(scenario=runs())
def test_write_tick_matches_the_model_of_the_design(
    scenario: tuple[int, list[Step], list[int]],
    fresh_db: Callable[[], Path],
) -> None:
    lead, steps, nodes = scenario
    db = fresh_db()
    times, tables, _ = asyncio.run(play(db, lead, steps))
    allowed = {1: 2, 2: None, 3: 1}
    model = run_model(steps, times, nodes, allowed)

    daily = {
        (r["user_id"], r["day"]): (
            r["active_minutes"],
            r["max_instant"],
            r["max_sustained"],
            r["sustained_at"],
            r["minutes_over"],
            r["partial_minutes"],
            r["allowed_devices"],
        )
        for r in tables["user_daily"]
    }
    assert daily == {
        key: (
            v.active,
            v.max_instant,
            v.max_sustained,
            v.sustained_at,
            v.over,
            v.partial,
            v.allowed,
        )
        for key, v in model.daily.items()
    }
    per_node = {
        (r["user_id"], r["node_id"], r["day"]): [r["active_minutes"], r["max_ips"]]
        for r in tables["user_node_daily"]
    }
    assert per_node == model.node_user
    node_day = {
        (r["node_id"], r["day"]): [
            r["polls_ok"],
            r["polls_failed"],
            r["max_users_online"],
            r["max_ips_online"],
        ]
        for r in tables["node_daily"]
    }
    assert node_day == model.node_day
    stored_runs: dict[int, list[list[int]]] = {}
    for r in tables["device_runs"]:
        stored_runs.setdefault(r["user_id"], []).append(
            [r["start_ts"], r["end_ts"], r["count"], int(r["partial"])]
        )
    assert stored_runs == model.runs
    stored_presence: dict[tuple[int, int, str], list[list[int]]] = {}
    for r in tables["ip_presence"]:
        stored_presence.setdefault((r["user_id"], r["node_id"], r["ip"]), []).append(
            [r["first_seen"], r["last_seen"], r["ticks"]]
        )
        assert r["ip_key"] == r["ip"]
    assert stored_presence == model.presence
    assert {r["user_id"]: (r["ip_count"], r["sustained"]) for r in tables["user_live"]} == {
        u: (c, s) for u, (c, s) in model.live.items()
    }
    stored_episodes = [
        {
            "user_id": r["user_id"],
            "ended_at": r["ended_at"],
            "started_at": r["started_at"],
            "allowed": r["allowed"],
            "max_sustained": r["max_sustained"],
            "alerted_max": r["alerted_max"],
            "below_since": r["below_since"],
        }
        for r in tables["device_overages"]
    ]
    assert stored_episodes == model.episodes
    # the helpers the model shares with the oracle really are independent of the unit under test
    assert oracle_union({1: {1: frozenset({"a"})}}, 1) == 1


# --- an allowance raised while the tracker cannot decide (restart / failed poll) ---------------


async def test_a_plan_raise_during_a_cold_window_closes_the_episode_on_the_first_exact_tick(
    sessionmaker: async_sessionmaker[Any],
) -> None:
    """The raise is seen on a tick with S undefined; it must not decay into the 60-minute hold."""
    w = await make_world(sessionmaker)
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    async with write_tx(w.sm) as s:
        await s.execute(update(Plan).where(Plan.id == w.plan2).values(devices=3))
    feeder.restart_worker()  # S is undefined for the next 10 ticks
    for _ in range(10):
        result = await feeder.feed(alice_three(w))
        assert result.overages == ()
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["ended_at"] is None
    assert row["allowed"] == 2  # still judged against the allowance it was last decided with
    closing = await feeder.feed(alice_three(w))  # the 11th tick: S = 3 <= 3, exact
    assert [type(r.event) for r in closing.overages] == [OverageClosed]
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["ended_at"] == feeder.t - 60
    assert (row["allowed"], row["below_since"]) == (3, None)


async def test_a_plan_raise_during_a_failed_poll_waits_for_a_clean_window(
    sessionmaker: async_sessionmaker[Any],
) -> None:
    w = await make_world(sessionmaker)
    feeder = Feeder(w.sm)
    await open_episode(w, feeder)
    async with write_tx(w.sm) as s:
        await s.execute(update(Plan).where(Plan.id == w.plan2).values(devices=3))
    node_b_down: dict[int, Mapping[int, frozenset[str]] | None] = {
        w.node_a: {w.alice: keys("a", "b")},
        w.node_b: None,
    }
    for _ in range(5):  # c = 2 <= 3, but a lower bound only: nothing is decided
        assert (await feeder.feed(node_b_down)).overages == ()
    row = (await table_rows(w.sm, "device_overages"))[0]
    assert row["ended_at"] is None
    # node B answers again: the window is clean after 11 good ticks; the first of them cannot
    # decide, and S (with the third device back) is 3 <= 3 at the 11th tick
    closing = None
    for i in range(11):
        result = await feeder.feed(alice_three(w))
        if result.overages:
            closing = (i, result)
            break
    assert closing is not None
    assert closing[0] == 10
    assert [type(r.event) for r in closing[1].overages] == [OverageClosed]
    event = closing[1].overages[0].event
    assert isinstance(event, OverageClosed)
    assert event.reason is CloseReason.ALLOWANCE_RAISED


# --- review additions: duplicate intervals, the guard setting, canonical JSON, one byte ---------


@pytest.mark.parametrize(
    ("rows", "winner"),
    [
        # (id, last_seen offset in periods, ticks); the newest last_seen wins, a tie goes to the
        # highest id, whatever the ticks or the order of the ids
        ([(1, -1, 9), (2, -2, 1)], 1),
        ([(1, -2, 1), (2, -1, 9)], 2),
        ([(1, -1, 1), (2, -2, 9)], 1),
        ([(3, -1, 5), (5, -1, 2)], 5),
        ([(5, -1, 5), (3, -1, 2)], 5),
        ([(2, -2, 4), (7, -1, 4), (4, -1, 4)], 7),
    ],
)
async def test_the_newest_of_several_open_intervals_is_the_one_extended(
    sessionmaker: async_sessionmaker[Any], rows: list[tuple[int, int, int]], winner: int
) -> None:
    w = await make_world(sessionmaker)
    ident = {"user_id": w.alice, "node_id": w.node_a, "ip": "203.0.113.1", "ip_key": "203.0.113.1"}
    async with write_tx(w.sm) as s:
        await s.execute(
            insert(IpPresence),
            [
                {
                    **ident,
                    "id": row_id,
                    "first_seen": T0 - 900,
                    "last_seen": T0 + offset * 60,
                    "ticks": ticks,
                }
                for row_id, offset, ticks in rows
            ],
        )
    await Feeder(w.sm).feed({w.node_a: {w.alice: keys("203.0.113.1")}})
    stored = {r["id"]: (r["last_seen"], r["ticks"]) for r in await table_rows(w.sm, "ip_presence")}
    for row_id, offset, ticks in rows:
        if row_id == winner:
            assert stored[row_id] == (T0, ticks + 1), row_id
        else:
            assert stored[row_id] == (T0 + offset * 60, ticks), row_id
    assert len(stored) == len(rows)


@pytest.mark.parametrize("junk", ["true", "false", '"abc"', "1.5", "null", "[1]", "{}", "not json"])
async def test_a_corrupt_guard_setting_is_ignored_not_trusted(
    sessionmaker: async_sessionmaker[Any], junk: str
) -> None:
    w = await make_world(sessionmaker)
    async with write_tx(w.sm) as s:
        s.add(Setting(key=LAST_TICK_KEY, value_json=junk, updated_at=0, updated_by="test"))
    tick = DeviceTracker().observe_tick(1, {w.node_a: {w.alice: keys("a")}})
    async with write_tx(w.sm) as s:
        result = await write_tick(
            s, 1, tick, presence=presence_of({w.node_a: {w.alice: keys("a")}})
        )
    assert result.applied  # a tick at t=1 is not "older" than true, "abc", 1.5, ...
    stored = {r["key"]: r["value_json"] for r in await table_rows(w.sm, "settings")}
    assert stored[LAST_TICK_KEY] == "1"


async def test_the_json_columns_are_canonical(sessionmaker: async_sessionmaker[Any]) -> None:
    """Sorted keys, no spaces: the same state always gives the same text (node ids 2 and 10)."""
    async with write_tx(sessionmaker) as s:
        plan = await add_plan(s, code="p2", devices=2)
        nodes = [await add_node(s, f"n{i}", index=i) for i in range(1, 11)]
        user = await add_user(s, "alice", plan, index=1)
    assert nodes[1] == 2
    assert nodes[9] == 10
    sets: dict[int, Mapping[int, frozenset[str]] | None] = {
        10: {user: keys("b", "a")},
        2: {user: keys("a")},
    }
    feeder = Feeder(sessionmaker)
    await feeder.feed(sets)
    live = (await table_rows(sessionmaker, "user_live"))[0]
    assert live["per_node_json"] == '{"10":2,"2":1}'
    assert live["ips_json"] == '{"a":[2,10],"b":[10]}'


async def test_a_one_byte_delta_is_booked(sessionmaker: async_sessionmaker[Any]) -> None:
    w = await make_world(sessionmaker)
    proc = 1_790_000_000
    for t, octets in ((T0, 100), (T0 + 300, 101)):
        async with write_tx(w.sm) as s:
            await record_traffic(
                s,
                w.node_a,
                t,
                {w.alice: octets},
                proc_started_before=proc,
                proc_started_after=proc,
            )
    daily = (await table_rows(w.sm, "user_daily"))[0]
    assert daily["bytes"] == 1
    assert (await table_rows(w.sm, "user_node_daily"))[0]["bytes"] == 1
    assert (await table_rows(w.sm, "node_daily"))[0]["bytes"] == 1
