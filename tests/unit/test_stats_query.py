# ruff: noqa: F811, PT018  (imported fixtures are used as parameters; ``assert a and b`` is clear)
"""``mtpanel.domain.stats_query``: the read-side of the statistics screens.

Pure builders are tested on hand-made inputs; the queries on a migrated temporary database filled
by ``tests/integration/ui_stats/seed.py`` (numbers a reader can add up by hand) and, for the shape
of what the real writers produce, by ``scripts/demo_stats.py``. ``EXPLAIN QUERY PLAN`` checks pin
the index use of the heavy reads.
"""

from __future__ import annotations

import sys
from collections.abc import Awaitable, Callable
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import (
    DeviceOverage,
    DeviceRun,
    IpPresence,
    Setting,
    UserDaily,
    UserLive,
)
from mtpanel.domain import stats_query as sq
from mtpanel.domain.stats_query import (
    ChartData,
    ChartSeries,
    DayCell,
    Freshness,
    RunRow,
    TrafficPeriod,
)
from mtpanel.timeutil import expiry_date
from tests.integration.ui_stats.conftest import world  # noqa: F401  (fixture)
from tests.integration.ui_stats.seed import (
    GIB,
    MIB,
    World,
    capture_selects,
    new_user,
    query_plans,
)
from tests.unit.test_web_harness import WebEnv, fast_argon2, web_env  # noqa: F401  (fixtures)

NOW = 1_767_225_600  # 2026-01-01T00:00:00Z, a multiple of 600
SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


# --- small pure helpers --------------------------------------------------------------------------


def test_msk_midnight_and_day_range() -> None:
    assert sq.msk_midnight(date(2026, 1, 1)) == NOW - 3 * 3600
    days = sq.day_range(date(2025, 12, 30), date(2026, 1, 2))
    assert [d.isoformat() for d in days] == ["2025-12-30", "2025-12-31", "2026-01-01", "2026-01-02"]
    assert sq.day_range(date(2026, 1, 2), date(2026, 1, 1)) == []
    assert len(sq.day_range(date(2025, 1, 1), date(2025, 12, 31))) == 365


@pytest.mark.parametrize(
    ("allowed", "sustained", "state"),
    [
        (None, None, "nolimit"),
        (None, 9, "nolimit"),
        (2, None, "warming"),
        (2, 0, "ok"),
        (2, 2, "ok"),
        (2, 3, "over"),
        (0, 1, "over"),
    ],
)
def test_device_state(allowed: int | None, sustained: int | None, state: str) -> None:
    assert sq.device_state(allowed, sustained) == state


def test_slot_for_keeps_the_first_seven_and_folds_the_rest() -> None:
    assert [sq.slot_for(i, 3) for i in range(3)] == [1, 2, 3]
    assert [sq.slot_for(i, 8) for i in range(8)] == [1, 2, 3, 4, 5, 6, 7, 8]
    assert [sq.slot_for(i, 12) for i in range(12)] == [1, 2, 3, 4, 5, 6, 7, 8, 8, 8, 8, 8]


@pytest.mark.parametrize(
    ("last_tick", "heartbeat", "age", "worker", "stale"),
    [
        (None, None, None, "unknown", True),
        (NOW - 60, NOW - 10, 60, "ok", False),
        (NOW - 60, NOW - 121, 60, "down", True),
        (NOW - 181, NOW - 10, 181, "ok", True),
        (NOW - 180, None, 180, "unknown", False),
        (NOW + 500, NOW + 500, 0, "down", True),  # clock fault: never a negative age, never alive
        (NOW, NOW + 120, 0, "ok", False),  # a little ahead is rounding, exactly at the limit
        (NOW, NOW + 121, 0, "down", True),  # one second more is a clock fault (as on the Overview)
        (NOW, NOW - 120, 0, "ok", False),  # exactly at the stale limit
    ],
)
def test_freshness_properties(
    last_tick: int | None, heartbeat: int | None, age: int | None, worker: str, stale: bool
) -> None:
    fresh = Freshness(now=NOW, last_tick_at=last_tick, heartbeat_at=heartbeat)
    assert fresh.age_s == age
    assert fresh.worker == worker
    assert fresh.stale is stale
    assert fresh.has_data is (last_tick is not None)


def test_chart_data_json_is_empty_when_nothing_is_known() -> None:
    chart = ChartData(
        x=[1, 2, 3], series=[ChartSeries("a", [None, None, None])], unit="count", partial=[2]
    )
    assert chart.has_data is False
    assert chart.as_json() == {"x": [], "series": [], "unit": "count", "partial": []}
    only_limit = ChartData(x=[1], series=[ChartSeries("lim", [2], role="limit")], unit="count")
    assert only_limit.has_data is False  # a reference line alone is not data


def test_chart_data_json_contract() -> None:
    chart = ChartData(
        x=[10, 20],
        series=[ChartSeries("a", [1, None], slot=3), ChartSeries("b", [2, 5], role="partial")],
        unit="bytes",
        partial=[20],
    )
    assert chart.as_json() == {
        "x": [10, 20],
        "series": [
            {"label": "a", "values": [1, None], "role": "main", "slot": 3},
            {"label": "b", "values": [2, 5], "role": "partial"},
        ],
        "unit": "bytes",
        "partial": [20],
    }


# --- the device chart ----------------------------------------------------------------------------


def runs(*items: tuple[int, int, int, bool]) -> list[RunRow]:
    return [RunRow(start, end, count, partial) for start, end, count, partial in items]


def test_device_chart_buckets_and_edges() -> None:
    first = NOW - 86400
    chart = sq.build_device_chart(
        runs(
            (first + 300, first + 420, 2, False),  # minutes 5, 6, 7 (the end minute is inclusive)
            (first + 600, first + 600, 4, False),  # a one-tick run
        ),
        now=NOW,
        hours=24,
        allowed=None,
        data_until=NOW,
    )
    values = chart.series[0].values
    assert chart.x[0] == first and chart.x[-1] == NOW and len(chart.x) == 1441
    assert values[4] == 0 and values[5:8] == [2, 2, 2] and values[8] == 0
    assert values[10] == 4 and values[11] == 0
    assert len(chart.series) == 1  # no partial run, no limit
    assert chart.unit == "count"


def test_device_chart_a_bucket_takes_the_largest_run_touching_it() -> None:
    chart = sq.build_device_chart(
        runs((NOW - 6000, NOW - 5900, 2, False), (NOW - 5880, NOW - 5700, 5, False)),
        now=NOW,
        hours=168,
        allowed=2,
        data_until=NOW,
    )
    values = chart.series[0].values
    index = (NOW - 5880 - (NOW - 168 * 3600)) // 600
    assert chart.x[1] - chart.x[0] == 600
    assert values[index] == 5  # the 10-minute bucket holds both runs: the larger count wins
    assert chart.series[-1].role == "limit"


def test_device_chart_partial_overlay_and_limit() -> None:
    chart = sq.build_device_chart(
        runs((NOW - 600, NOW - 300, 3, True), (NOW - 240, NOW - 120, 2, False)),
        now=NOW,
        hours=24,
        allowed=2,
        data_until=NOW - 60,
    )
    main, partial, limit = chart.series
    assert (main.role, partial.role, limit.role) == ("main", "partial", "limit")
    i = len(chart.x) - 1 - 10  # NOW - 600
    assert partial.values[i] == 3 and partial.values[i + 6] is None
    assert limit.values[i] == 2
    assert main.values[-1] is None and limit.values[-1] is None  # after the last applied tick
    assert main.values[-2] == 0  # NOW - 60: measured, no device


def test_device_chart_without_a_data_end_stops_at_the_last_run() -> None:
    chart = sq.build_device_chart(
        runs((NOW - 600, NOW - 300, 1, False)), now=NOW, hours=24, allowed=None, data_until=None
    )
    values = chart.series[0].values
    last_measured = max(i for i, v in enumerate(values) if v is not None)
    assert chart.x[last_measured] == NOW - 300
    assert values[last_measured + 1] is None


def test_device_chart_without_runs_is_empty_whatever_the_worker_did() -> None:
    chart = sq.build_device_chart([], now=NOW, hours=24, allowed=2, data_until=NOW)
    assert chart.has_data is False
    assert chart.as_json()["x"] == []


def test_device_chart_ignores_runs_outside_the_window_without_failing() -> None:
    chart = sq.build_device_chart(
        runs((NOW + 5000, NOW + 6000, 3, False), (NOW - 90000, NOW - 89000, 3, False)),
        now=NOW,
        hours=24,
        allowed=None,
        data_until=NOW,
    )
    assert set(chart.series[0].values) == {0}


# --- the daily charts ----------------------------------------------------------------------------


def day_row(day: str, nbytes: int, partial: int = 0) -> sq.UserDayRow:
    return sq.UserDayRow(day, nbytes, 10, 1, 1, None, 2, 0, 1, partial)


def test_user_traffic_chart_has_gaps_and_marks_partial_days() -> None:
    chart = sq.build_user_traffic_chart(
        [day_row("2025-12-31", 5), day_row("2026-01-02", 7, partial=3)],
        last=date(2026, 1, 3),
        days=4,
    )
    assert chart.x == [sq.msk_midnight(date(2025, 12, 31)) + i * 86400 for i in range(4)]
    assert chart.series[0].values == [5, None, 7, None]
    assert chart.partial == [sq.msk_midnight(date(2026, 1, 2))]
    assert chart.unit == "bytes"


def period(nodes: int, days: int = 3) -> TrafficPeriod:
    cells = {}
    for n in range(1, nodes + 1):
        for d in range(days):
            if n == 2 and d == 1:
                continue  # a gap
            cells[(n, f"2026-01-0{d + 1}")] = DayCell(
                bytes=n * 100 + d, polls_ok=10, polls_failed=0
            )
    return TrafficPeriod(
        days=sq.day_range(date(2026, 1, 1), date(2026, 1, days)),
        nodes=[(n, f"node-{n}") for n in range(1, nodes + 1)],
        cells=cells,
    )


def test_traffic_chart_one_series_per_node_with_gaps() -> None:
    chart = sq.build_traffic_chart(period(3))
    assert [s.label for s in chart.series] == ["node-1", "node-2", "node-3"]
    assert chart.series[1].values == [200, None, 202]
    assert [s.slot for s in chart.series] == [1, 2, 3]
    assert chart.partial == []


def test_traffic_chart_a_node_without_rows_has_no_series_but_keeps_other_slots() -> None:
    p = period(3)
    without_two = TrafficPeriod(
        days=p.days, nodes=p.nodes, cells={k: v for k, v in p.cells.items() if k[0] != 2}
    )
    chart = sq.build_traffic_chart(without_two)
    assert [(s.label, s.slot) for s in chart.series] == [("node-1", 1), ("node-3", 3)]


def test_traffic_chart_folds_nodes_beyond_the_palette() -> None:
    chart = sq.build_traffic_chart(period(11))
    assert len(chart.series) == 8
    assert [s.slot for s in chart.series] == [1, 2, 3, 4, 5, 6, 7, 8]
    folded = chart.series[-1]
    assert folded.label == "Остальные ноды"
    # nodes 8..11 are summed: day 0 is 800 + 900 + 1000 + 1100, every next day adds 4
    assert folded.values == [3800, 3804, 3808]


def test_traffic_chart_marks_days_with_failed_polls() -> None:
    p = period(2)
    p.cells[(1, "2026-01-02")] = DayCell(bytes=1, polls_ok=5, polls_failed=2)
    chart = sq.build_traffic_chart(p)
    assert chart.partial == [sq.msk_midnight(date(2026, 1, 2))]
    assert p.day_incomplete(date(2026, 1, 2)) is True
    assert p.day_incomplete(date(2026, 1, 1)) is False
    totals = {t.name: t for t in p.node_totals()}
    assert totals["node-1"].days_incomplete == 1 and totals["node-2"].days_with_data == 2
    assert p.day_total(date(2026, 1, 2)) == 1  # node-2 has a gap that day: only node-1 counts
    empty_day = TrafficPeriod(days=[date(2026, 1, 1)], nodes=[(1, "n")], cells={})
    assert empty_day.day_total(date(2026, 1, 1)) is None
    assert empty_day.has_data is False


# --- the queries on a seeded database ------------------------------------------------------------


async def test_freshness_reads_the_two_settings(world: World, web_env: WebEnv) -> None:
    async with read_session(web_env.sm) as s:
        fresh = await sq.freshness(s, world.now)
    assert fresh.last_tick_at == world.last_tick and fresh.heartbeat_at == world.now - 10


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0", 0),  # the epoch itself is a number, a negative one is not
        ("1767225000", 1767225000),
        ("1767225000.9", 1767225000),
        ('{"at": 1767225000}', 1767225000),
        ("true", None),
        ("-5", None),
        ("99999999999999", None),
        ('"text"', None),
        ("not json", None),
        ("null", None),
        ("[1]", None),
    ],
)
async def test_freshness_survives_odd_setting_values(
    web_env: WebEnv, raw: str, expected: int | None
) -> None:
    async with write_tx(web_env.sm) as s:
        s.add(Setting(key=sq.LAST_TICK_KEY, value_json=raw, updated_at=1, updated_by="t"))
    async with read_session(web_env.sm) as s:
        fresh = await sq.freshness(s, NOW)
    assert fresh.last_tick_at == expected
    assert fresh.heartbeat_at is None


async def test_open_episodes_join_the_live_numbers(world: World, web_env: WebEnv) -> None:
    async with read_session(web_env.sm) as s:
        rows = await sq.open_episodes(s)
    assert [r.username for r in rows] == ["alice", "mallory"]
    alice = rows[0]
    assert (alice.allowed, alice.max_sustained, alice.sustained_now, alice.ip_count_now) == (
        2,
        3,
        3,
        3,
    )
    assert alice.live_ts == world.last_tick and alice.ended_at is None
    assert rows[1].acknowledged_at is not None and rows[1].note is not None


async def test_an_open_episode_of_an_offline_user_has_no_live_numbers(
    world: World, web_env: WebEnv
) -> None:
    async with write_tx(web_env.sm) as s:
        await s.execute(delete(UserLive).where(UserLive.user_id == world.user_ids["alice"]))
    async with read_session(web_env.sm) as s:
        alice = (await sq.open_episodes(s))[0]
    assert alice.live_ts is None and alice.sustained_now is None and alice.ip_count_now is None


async def test_closed_episodes_window_order_and_limits(world: World, web_env: WebEnv) -> None:
    async with read_session(web_env.sm) as s:
        since = world.now - sq.CLOSED_EPISODE_DAYS * 86400
        rows = await sq.closed_episodes(s, since=since)
        assert [r.username for r in rows] == ["bob", "frank"]
        assert rows[1].user_deleted is True and rows[0].note == "проверено"
        assert await sq.count_closed_episodes(s, since=since) == 2
        assert [r.username for r in await sq.closed_episodes(s, since=0)] == [
            "bob",
            "frank",
            "carol",
        ]
        assert len(await sq.closed_episodes(s, since=0, limit=1)) == 1
        assert len(await sq.closed_episodes(s, since=0, limit=-5)) == 1  # clamped, not an error
        assert len(await sq.closed_episodes(s, since=0, limit=10**9)) == 3
        assert await sq.closed_episodes(s, since=world.now + 1) == []


async def test_user_episodes_newest_first(world: World, web_env: WebEnv) -> None:
    async with write_tx(web_env.sm) as s:
        s.add(
            DeviceOverage(
                user_id=world.user_ids["bob"],
                started_at=world.now - 10 * 86400,
                ended_at=world.now - 9 * 86400,
                allowed=2,
                max_sustained=3,
            )
        )
    async with read_session(web_env.sm) as s:
        rows = await sq.user_episodes(s, world.user_ids["bob"])
        assert [r.started_at for r in rows] == [world.now - 86400, world.now - 10 * 86400]
        assert len(await sq.user_episodes(s, world.user_ids["bob"], limit=1)) == 1
        assert await sq.user_episodes(s, world.user_ids["erin"]) == []


async def test_online_now_order_filters_and_totals(world: World, web_env: WebEnv) -> None:
    async with read_session(web_env.sm) as s:
        page = await sq.online_now(s)
        assert [r.username for r in page.rows] == [
            "dave",
            "alice",
            "mallory",
            "bob",
            "frank",
            "carol",
        ]
        # bob and carol use an address that alice also uses: 10 listed, 8 distinct
        assert (page.online_users, page.online_ips, page.over_users) == (6, 8, 2)
        assert page.total == 6
        alice = next(r for r in page.rows if r.username == "alice")
        assert alice.state == "over" and alice.allowed == 2 and alice.per_node != {}
        assert next(r for r in page.rows if r.username == "frank").deleted is True
        carol = next(r for r in page.rows if r.username == "carol")
        assert carol.allowed == 5 and carol.state == "warming"  # devices_override wins
        # filters change the rows and the total, never the fleet summary
        filtered = await sq.online_now(s, q="  ПЕТРОВ ")
        assert [r.username for r in filtered.rows] == ["bob"]
        assert (filtered.total, filtered.online_users) == (1, 6)
        by_category = await sq.online_now(s, category="ДРУЗЬЯ")
        assert [r.username for r in by_category.rows] == ["alice", "carol"]
        by_plan = await sq.online_now(s, plan_id=world.plan_ids["free"])
        assert [r.username for r in by_plan.rows] == ["dave"]
        paged = await sq.online_now(s, limit=2, offset=2)
        assert [r.username for r in paged.rows] == ["mallory", "bob"] and paged.total == 6
        assert (await sq.online_now(s, offset=99)).rows == []
        assert len((await sq.online_now(s, limit=0)).rows) == 1  # clamped to 1
        assert (await sq.online_now(s, q="%")).total == 0  # a LIKE wildcard is just a character


async def test_online_now_tolerates_a_damaged_per_node_column(
    world: World, web_env: WebEnv
) -> None:
    async with write_tx(web_env.sm) as s:
        row = await s.get(UserLive, world.user_ids["bob"])
        assert row is not None
        row.per_node_json = "{broken"
    async with read_session(web_env.sm) as s:
        page = await sq.online_now(s, q="bob")
    assert page.rows[0].per_node == {}


async def test_user_live_row(world: World, web_env: WebEnv) -> None:
    async with read_session(web_env.sm) as s:
        row = await sq.user_live_row(s, world.user_ids["alice"])
        assert row is not None
        n1, n2 = world.node_ids["node-1"], world.node_ids["node-2"]
        assert row.per_node == {n1: 2, n2: 1}
        assert row.ips == {
            "198.51.100.1": [n1],
            "198.51.100.2": [n1],
            "198.51.100.3": [n2],
        }
        assert (row.ip_count, row.sustained, row.ts) == (3, 3, world.last_tick)
        assert await sq.user_live_row(s, world.user_ids["erin"]) is None
        assert await sq.user_live_row(s, 999_999) is None


async def test_traffic_period_and_totals(world: World, web_env: WebEnv) -> None:
    last = expiry_date(world.now)
    first = date.fromordinal(last.toordinal() - 29)
    async with read_session(web_env.sm) as s:
        p = await sq.load_traffic_period(s, first=first, last=last)
        assert len(p.days) == 30 and p.has_data and len(p.cells) == 18
        assert p.total_bytes == 9 * (20 * GIB + 612 * MIB)
        totals = {t.name: t for t in p.node_totals()}
        assert totals["node-1"].bytes == 9 * 12 * GIB and totals["node-1"].days_incomplete == 0
        assert totals["node-2"].days_incomplete == 1
        assert p.day_incomplete(date.fromisoformat(world.day(3))) is True
        assert p.day_total(date.fromisoformat(world.day(5))) is None  # the gap
        assert p.day_total(last) == 20 * GIB + 612 * MIB
        one = await sq.load_traffic_period(s, first=last, last=last)  # bounded exactly
        assert len(one.cells) == 2
        empty = await sq.load_traffic_period(s, first=date(2000, 1, 1), last=date(2000, 1, 2))
        assert empty.has_data is False and empty.node_totals() == []


async def test_top_users(world: World, web_env: WebEnv) -> None:
    last = expiry_date(world.now)
    first = date.fromordinal(last.toordinal() - 29)
    async with read_session(web_env.sm) as s:
        top = await sq.top_users(s, first=first, last=last)
        assert [t.username for t in top] == ["frank", "bob", "carol", "alice", "dave", "mallory"]
        assert top[0].bytes == 9 * 4 * GIB and top[0].deleted is True
        assert top[3].bytes == 8 * GIB + 5_000_000
        limited = await sq.top_users(s, first=first, last=last, limit=2)
        assert [t.username for t in limited] == ["frank", "bob"]
        assert len(await sq.top_users(s, first=first, last=last, limit=0)) == 1
        today_only = await sq.top_users(s, first=last, last=last)  # a narrower period
        assert today_only[0].username == "frank" and today_only[3].username == "dave"
        assert await sq.top_users(s, first=date(2000, 1, 1), last=date(2000, 1, 2)) == []


async def test_top_users_gives_the_same_answer_with_either_read_strategy(
    world: World, web_env: WebEnv
) -> None:
    """Under 90 days the day index is used, from 90 days a primary-key scan: same numbers."""
    last = expiry_date(world.now)
    async with read_session(web_env.sm) as s:
        by_index = await sq.top_users(s, first=date.fromordinal(last.toordinal() - 88), last=last)
        by_scan = await sq.top_users(s, first=date.fromordinal(last.toordinal() - 89), last=last)
    assert by_index == by_scan and by_scan != []


async def test_user_daily_and_node_rows(world: World, web_env: WebEnv) -> None:
    uid = world.user_ids["alice"]
    last = expiry_date(world.now)
    async with read_session(web_env.sm) as s:
        rows = await sq.user_daily_rows(
            s, uid, first=date.fromordinal(last.toordinal() - 9), last=last
        )
        assert [r.day for r in rows] == sorted(r.day for r in rows)
        assert len(rows) == 9 and rows[-1].day == world.today
        today = rows[-1]
        assert (today.bytes, today.minutes_over, today.partial_minutes) == (5_000_000, 36, 1)
        assert len(await sq.user_daily_rows(s, uid, first=last, last=last)) == 1
        nodes = await sq.user_node_day_rows(s, uid, last)
        assert [(n.node_id, n.bytes, n.max_ips) for n in nodes] == [
            (world.node_ids["node-1"], 3_000_000, 2),
            (world.node_ids["node-2"], 2_000_000, 1),
        ]
        assert await sq.user_node_day_rows(s, uid, date(2000, 1, 1)) == []
        assert await sq.node_names(s) == {
            world.node_ids["node-1"]: "node-1",
            world.node_ids["node-2"]: "node-2",
        }
        assert await sq.traffic_updated_at(s) == world.now - 120


async def test_device_runs_for_finds_the_run_that_began_before_the_window(
    world: World, web_env: WebEnv
) -> None:
    uid = world.user_ids["alice"]
    now = world.now
    async with read_session(web_env.sm) as s:
        everything = await sq.device_runs_for(s, uid, since=now - 86400, until=now)
        assert [(r.count, r.partial) for r in everything] == [(1, False), (2, False), (3, True)]
        # the window opens inside the third run: it began before and is still returned
        assert [r.count for r in await sq.device_runs_for(s, uid, since=now - 3000, until=now)] == [
            3
        ]
        assert await sq.device_runs_for(s, uid, since=now - 100, until=now) == []
        # a run that ended exactly at ``since`` still touches the window
        assert [r.count for r in await sq.device_runs_for(s, uid, since=now - 120, until=now)] == [
            3
        ]
        assert await sq.device_runs_for(s, world.user_ids["erin"], since=0, until=now) == []


async def test_a_run_with_a_zero_count_is_ignored(world: World, web_env: WebEnv) -> None:
    async with write_tx(web_env.sm) as s:
        s.add(
            DeviceRun(
                user_id=world.user_ids["bob"],
                start_ts=NOW - 500,
                end_ts=NOW - 400,
                count=0,
                partial=False,
            )
        )
    async with read_session(web_env.sm) as s:
        assert await sq.device_runs_for(s, world.user_ids["bob"], since=NOW - 1000, until=NOW) == []


async def test_ip_evidence_groups_by_node_and_names_the_others(
    world: World, web_env: WebEnv
) -> None:
    async with read_session(web_env.sm) as s:
        ev = await sq.ip_evidence(s, world.user_ids["alice"], now=world.now)
    assert [g.node_name for g in ev.groups] == ["node-1", "node-2"]
    assert (ev.shown, ev.total, ev.truncated) == (4, 4, False)  # 203.0.113.9 is 40 days old
    node1 = {r.ip: r for r in ev.groups[0].rows}
    assert set(node1) == {"198.51.100.1", "198.51.100.2"}
    first = node1["198.51.100.1"]
    assert (first.minutes, first.intervals) == (111, 2)
    assert first.first_seen == world.now - 5 * 86400 and first.last_seen == world.now - 60
    assert [(o.username, o.deleted) for o in first.others] == [
        ("bob", False),
        ("dave", False),
        ("frank", True),
    ]
    assert first.others_more == 0
    assert [o.username for o in node1["198.51.100.2"].others] == ["carol"]
    ipv6 = next(r for r in ev.groups[1].rows if r.ip.startswith("2001"))
    assert ipv6.ip_key == "2001:db8:0:1::/64" and ipv6.others == []
    assert ev.groups[0].rows[0].last_seen >= ev.groups[0].rows[-1].last_seen  # newest first


async def test_ip_evidence_caps_the_other_users_at_five(world: World, web_env: WebEnv) -> None:
    async with write_tx(web_env.sm) as s:
        for i in range(8):
            user = new_user(f"shared{i}", plan_id=None, now=world.now)
            s.add(user)
            await s.flush()
            s.add(
                IpPresence(
                    user_id=user.id,
                    node_id=world.node_ids["node-1"],
                    ip="198.51.100.2",
                    ip_key="198.51.100.2",
                    first_seen=world.now - 100,
                    last_seen=world.now - 50,
                    ticks=2,
                )
            )
    async with read_session(web_env.sm) as s:
        ev = await sq.ip_evidence(s, world.user_ids["alice"], now=world.now)
    row = next(r for g in ev.groups for r in g.rows if r.ip == "198.51.100.2")
    # carol + eight others = nine other users: five names, four more
    assert len(row.others) == 5 and row.others_more == 4
    assert [o.username for o in row.others] == sorted(
        (o.username for o in row.others), key=str.lower
    )


async def test_ip_evidence_is_bounded_and_says_so(world: World, web_env: WebEnv) -> None:
    uid = world.user_ids["erin"]
    async with write_tx(web_env.sm) as s:
        s.add_all(
            [
                IpPresence(
                    user_id=uid,
                    node_id=world.node_ids["node-1"],
                    ip=f"10.0.{i // 250}.{i % 250 + 1}",
                    ip_key=f"10.0.{i // 250}.{i % 250 + 1}",
                    first_seen=world.now - 1000 - i,
                    last_seen=world.now - i,
                    ticks=1,
                )
                for i in range(260)
            ]
        )
    async with read_session(web_env.sm) as s:
        ev = await sq.ip_evidence(s, uid, now=world.now)
        small = await sq.ip_evidence(s, uid, now=world.now, limit=3)
    assert (ev.shown, ev.total, ev.truncated) == (200, 260, True)
    assert (small.shown, small.total) == (3, 260)
    assert [r.last_seen for r in small.groups[0].rows] == [world.now, world.now - 1, world.now - 2]


async def test_ip_evidence_of_an_unknown_node_and_an_empty_user(
    world: World, web_env: WebEnv
) -> None:
    async with write_tx(web_env.sm) as s:
        s.add(
            IpPresence(
                user_id=world.user_ids["erin"],
                node_id=4242,
                ip="192.0.2.50",
                ip_key="192.0.2.50",
                first_seen=world.now - 10,
                last_seen=world.now,
                ticks=1,
            )
        )
    async with read_session(web_env.sm) as s:
        ev = await sq.ip_evidence(s, world.user_ids["erin"], now=world.now)
        assert [g.node_name for g in ev.groups] == ["нода №4242"]
        empty = await sq.ip_evidence(s, world.user_ids["dave"], now=world.now, days=0)
    assert empty.groups == [] and empty.shown == 0 and empty.truncated is False


# --- query plans ---------------------------------------------------------------------------------


async def plans_of(
    web_env: WebEnv,
    engine: AsyncEngine,
    db_path: Path,
    call: Callable[[AsyncSession], Awaitable[object]],
) -> list[str]:
    with capture_selects(engine) as captured:
        async with read_session(web_env.sm) as s:
            await call(s)
    return query_plans(db_path, captured)


async def test_the_device_run_reads_use_the_primary_key(
    world: World, web_env: WebEnv, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    uid = world.user_ids["alice"]
    plan = await plans_of(
        web_env,
        engine,
        migrated_db_path,
        lambda s: sq.device_runs_for(s, uid, since=NOW - 86400, until=NOW),
    )
    runs_lines = [line for line in plan if "device_runs" in line]
    assert runs_lines and all(
        line.startswith("SEARCH") and "PRIMARY KEY" in line for line in runs_lines
    ), plan
    assert not any(line.startswith("SCAN") for line in plan)


async def test_the_per_user_daily_reads_use_the_primary_key(
    world: World, web_env: WebEnv, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    uid = world.user_ids["alice"]
    today = expiry_date(world.now)

    async def call(s: AsyncSession) -> None:
        await sq.user_daily_rows(s, uid, first=today, last=today)
        await sq.user_node_day_rows(s, uid, today)
        await sq.user_live_row(s, uid)

    plan = await plans_of(web_env, engine, migrated_db_path, call)
    assert not any(line.startswith("SCAN") for line in plan), plan
    assert any("user_daily" in line and "user_id=? AND day>? AND day<?" in line for line in plan)
    assert any("user_node_daily" in line and "PRIMARY KEY" in line for line in plan)
    assert any("user_live" in line and "PRIMARY KEY" in line for line in plan)


async def test_the_evidence_reads_use_the_ip_presence_indexes(
    world: World, web_env: WebEnv, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    uid = world.user_ids["alice"]
    plan = await plans_of(
        web_env, engine, migrated_db_path, lambda s: sq.ip_evidence(s, uid, now=world.now)
    )
    presence = [line for line in plan if "ip_presence" in line]
    assert any("ix_ipp_user_last" in line for line in presence), plan
    assert any("ix_ipp_ipkey_last" in line for line in presence), plan
    assert not any(line.startswith("SCAN ip_presence") for line in plan), plan


async def test_the_node_traffic_read_uses_the_primary_key(
    world: World, web_env: WebEnv, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    last = expiry_date(world.now)
    plan = await plans_of(
        web_env,
        engine,
        migrated_db_path,
        lambda s: sq.load_traffic_period(
            s, first=date.fromordinal(last.toordinal() - 29), last=last
        ),
    )
    node_daily = [line for line in plan if "node_daily" in line]
    assert node_daily and all("PRIMARY KEY" in line and "day>?" in line for line in node_daily), (
        plan
    )


async def test_the_ranking_reads_the_day_index_for_short_periods_and_scans_the_key_for_long_ones(
    world: World, web_env: WebEnv, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    last = expiry_date(world.now)
    short = await plans_of(
        web_env,
        engine,
        migrated_db_path,
        lambda s: sq.top_users(s, first=date.fromordinal(last.toordinal() - 29), last=last),
    )
    assert any("user_daily USING INDEX ix_ud_day" in line for line in short), short
    long = await plans_of(
        web_env,
        engine,
        migrated_db_path,
        lambda s: sq.top_users(s, first=date.fromordinal(last.toordinal() - 364), last=last),
    )
    # one pass over the table in primary-key order: no per-row lookups through ix_ud_day and
    # no temporary b-tree for the GROUP BY (the groups come out already ordered)
    assert any(line == "SCAN user_daily" for line in long), long
    assert not any("ix_ud_day" in line for line in long), long
    assert not any("GROUP BY" in line for line in long), long


async def test_the_open_episode_list_uses_the_partial_index_and_the_closed_ones_scan_a_small_table(
    world: World, web_env: WebEnv, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    open_plan = await plans_of(web_env, engine, migrated_db_path, sq.open_episodes)
    assert any("ux_overage_open" in line for line in open_plan), open_plan
    closed_plan = await plans_of(
        web_env, engine, migrated_db_path, lambda s: sq.closed_episodes(s, since=0)
    )
    # no index covers ended_at: the table of *episodes* (not ticks) is scanned (documented need)
    assert any(line.startswith("SCAN device_overages") for line in closed_plan), closed_plan
    scanned = {line.split()[1] for line in open_plan + closed_plan if line.startswith("SCAN")}
    assert scanned <= {"device_overages", "u", "users"}, scanned  # nothing statistical is scanned


# --- what the real writers produce ---------------------------------------------------------------


async def test_the_readers_agree_with_the_real_writers(web_env: WebEnv) -> None:
    """Fill the database with ``scripts/demo_stats.py`` (DeviceTracker, write_tick, record_traffic,
    the alert manager) and check the read side against plain SQL on the same rows."""
    sys.path.insert(0, str(SCRIPTS))
    try:
        from demo_stats import seed_stats
    finally:
        sys.path.pop(0)
    from tests.integration.ui_stats.seed import make_world

    world = await make_world(web_env, stats=False)
    async with write_tx(web_env.sm) as s:  # the demo seeder wants a few dozen plain users
        for i in range(30):
            plan = world.plan_ids["m1d2" if i % 2 else "m3d3"]
            s.add(new_user(f"demo{i:02d}", plan_id=plan, now=world.now))
    web_env.clock.advance(7200)
    now = web_env.clock.now()
    await seed_stats(web_env.sm, now)
    last = expiry_date(now)
    since = date.fromordinal(last.toordinal() - 13)
    async with read_session(web_env.sm) as s:
        fresh = await sq.freshness(s, now)
        assert fresh.last_tick_at is not None and fresh.last_tick_at <= now
        assert fresh.age_s is not None and fresh.age_s < 120

        open_rows = await sq.open_episodes(s)
        db_open = (
            await s.execute(
                select(func.count())
                .select_from(DeviceOverage)
                .where(DeviceOverage.ended_at.is_(None))
            )
        ).scalar_one()
        assert open_rows and len(open_rows) == db_open
        assert all(ep.sustained_now is None or ep.sustained_now >= 0 for ep in open_rows)

        page = await sq.online_now(s, limit=500)
        live_users = (await s.execute(select(func.count()).select_from(UserLive))).scalar_one()
        assert page.online_users == live_users > 0
        assert page.over_users == sum(1 for r in page.rows if r.state == "over")
        known = [r.sustained for r in page.rows if r.sustained is not None]
        assert known == sorted(known, reverse=True)

        user_id = open_rows[0].user_id
        found = await sq.device_runs_for(s, user_id, since=now - 86400, until=now)
        chart = sq.build_device_chart(
            found, now=now, hours=24, allowed=None, data_until=fresh.last_tick_at
        )
        assert chart.has_data
        assert max(v for v in chart.series[0].values if v is not None) >= open_rows[0].allowed

        period_ = await sq.load_traffic_period(s, first=since, last=last)
        assert period_.has_data and period_.total_bytes > 0
        top = await sq.top_users(s, first=since, last=last)
        assert top and top == sorted(top, key=lambda t: -t.bytes)
        sum_rows = await s.execute(
            select(UserDaily.user_id, func.sum(UserDaily.bytes))
            .where(UserDaily.day >= since.isoformat())
            .group_by(UserDaily.user_id)
        )
        sums = {int(user_id): int(total) for user_id, total in sum_rows}
        assert all(sums[t.user_id] == t.bytes for t in top)  # the ranking is plain SQL's sum
        evidence = await sq.ip_evidence(s, user_id, now=now)
        assert evidence.total >= 1 and evidence.groups
        today_rows = await sq.user_daily_rows(s, user_id, first=last, last=last)
        assert today_rows and today_rows[0].max_instant >= today_rows[0].max_sustained


# --- review: boundaries the first tests left open ------------------------------------------------


async def test_the_ranking_switches_strategy_at_exactly_ninety_days(
    world: World, web_env: WebEnv, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    last = expiry_date(world.now)
    for days, indexed in ((89, True), (90, False)):
        plan = await plans_of(
            web_env,
            engine,
            migrated_db_path,
            lambda s, d=days: sq.top_users(
                s, first=date.fromordinal(last.toordinal() - d + 1), last=last
            ),
        )
        assert any("ix_ud_day" in line for line in plan) is indexed, (days, plan)


async def test_a_closed_episode_belongs_to_the_window_from_its_first_second(
    world: World, web_env: WebEnv
) -> None:
    ended = world.now - 5 * 86400
    async with write_tx(web_env.sm) as s:
        s.add(
            DeviceOverage(
                user_id=world.user_ids["erin"],
                started_at=ended - 100,
                ended_at=ended,
                allowed=2,
                max_sustained=3,
            )
        )
    async with read_session(web_env.sm) as s:
        at = await sq.closed_episodes(s, since=ended)
        after = await sq.closed_episodes(s, since=ended + 1)
        assert "erin" in [r.username for r in at]
        assert "erin" not in [r.username for r in after]
        assert await sq.count_closed_episodes(s, since=ended) == len(at)
        assert await sq.count_closed_episodes(s, since=ended + 1) == len(after)
        assert len(at) == len(after) + 1


async def test_online_now_is_capped_at_five_hundred_rows_per_call(
    world: World, web_env: WebEnv
) -> None:
    plan = world.plan_ids["m1d2"]
    async with write_tx(web_env.sm) as s:
        users = [new_user(f"bulk{i:04d}", plan_id=plan, now=world.now) for i in range(501)]
        s.add_all(users)
        await s.flush()
        s.add_all(
            UserLive(
                user_id=u.id,
                ts=world.last_tick,
                ip_count=1,
                sustained=1,
                ips_json='{"192.0.2.1": [1]}',
                per_node_json='{"1": 1}',
            )
            for u in users
        )
    async with read_session(web_env.sm) as s:
        page = await sq.online_now(s, limit=10**6)
        beyond = await sq.online_now(s, limit=501)
    assert (len(page.rows), page.total) == (500, 507)
    assert len(beyond.rows) == 500


async def test_a_user_without_traffic_is_not_ranked(world: World, web_env: WebEnv) -> None:
    last = expiry_date(world.now)
    async with write_tx(web_env.sm) as s:
        s.add(UserDaily(user_id=world.user_ids["erin"], day=last.isoformat(), bytes=0))
    async with read_session(web_env.sm) as s:
        top = await sq.top_users(s, first=last, last=last, limit=100)
    assert "erin" not in [t.username for t in top]
    assert top  # the others are there


async def test_an_address_seen_exactly_thirty_days_ago_is_still_evidence(
    world: World, web_env: WebEnv
) -> None:
    uid = world.user_ids["erin"]
    edge = world.now - sq.IP_EVIDENCE_DAYS * 86400
    async with write_tx(web_env.sm) as s:
        for ip, last_seen in (("10.9.0.1", edge), ("10.9.0.2", edge - 1)):
            s.add(
                IpPresence(
                    user_id=uid,
                    node_id=world.node_ids["node-1"],
                    ip=ip,
                    ip_key=ip,
                    first_seen=last_seen - 60,
                    last_seen=last_seen,
                    ticks=1,
                )
            )
    async with read_session(web_env.sm) as s:
        ev = await sq.ip_evidence(s, uid, now=world.now)
    assert [r.ip for g in ev.groups for r in g.rows] == ["10.9.0.1"]
    assert (ev.shown, ev.total) == (1, 1)
