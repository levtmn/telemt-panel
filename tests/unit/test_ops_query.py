"""``mtpanel.domain.ops_query``: the read queries behind the operations screens.

The pure formatters and parsers are checked directly; the queries run against a migrated temporary
database that is filled either with hand-written rows (edge cases) or by the real writers through
``scripts/demo_stats.py`` (``DeviceTracker``, ``write_tick``, ``record_traffic``,
``AlertManager``), so the read side is tested against rows of exactly the shape the worker makes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event, select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import EntryPoint, Plan, User
from mtpanel.domain import ops_query as q
from tests.integration.ui_ops.conftest import (
    SECRETS,
    WebEnv,
    add_alert,
    add_live,
    add_node,
    add_node_day,
    add_overage,
    add_resolved_alerts,
    add_user,
    make_plans,
    make_world,
    poll_ok,
    set_heartbeat,
    set_last_tick,
    set_node,
    set_setting,
    set_summary,
    summary,
)
from tests.unit.test_web_harness import build_env, fast_argon2  # noqa: F401  (autouse fixture)

NOW = 1_767_225_600  # FakeClock start: 2026-01-01 00:00:00 UTC, 03:00 in Moscow
SCRIPTS = str(Path(__file__).resolve().parents[2] / "scripts")


# --- pure helpers --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (-5, "0\xa0с"),
        (0, "0\xa0с"),
        (59, "59\xa0с"),
        (60, "1\xa0мин"),
        (3599, "59\xa0мин"),
        (3600, "1\xa0ч"),
        (3660, "1\xa0ч 1\xa0мин"),
        (86399, "23\xa0ч 59\xa0мин"),
        (86400, "1\xa0д"),
        (90000, "1\xa0д 1\xa0ч"),
        (3 * 86400 + 7200 + 59, "3\xa0д 2\xa0ч"),
    ],
)
def test_format_duration_ru(seconds: int, text: str) -> None:
    assert q.format_duration_ru(seconds) == text


@pytest.mark.parametrize(
    ("skew", "text"),
    [
        (0.0, "+0,0\xa0с"),
        (0.4, "+0,4\xa0с"),
        (-12.94, "−12,9\xa0с"),
        (99.94, "+99,9\xa0с"),
        (100.0, "+100\xa0с"),  # from 100 s on there is no decimal
        (-100.0, "−100\xa0с"),
        (120.4, "+120\xa0с"),
        (-3600.0, "−3600\xa0с"),
    ],
)
def test_format_skew_ru(skew: float, text: str) -> None:
    assert q.format_skew_ru(skew) == text


@pytest.mark.parametrize(
    ("ok", "failed", "tenths"),
    [
        (1440, 0, 1000),
        (1428, 12, 991),
        (99999, 1, 999),  # never rounds up to 100,0
        (1, 0, 1000),
        (0, 5, 0),
        (0, 0, None),
        (-3, 0, None),
        (5, -2, 1000),
    ],
)
def test_availability_rounds_down_so_100_means_no_failure(
    ok: int, failed: int, tenths: int | None
) -> None:
    assert q.availability_tenths(ok, failed) == tenths


@pytest.mark.parametrize(
    ("tenths", "text"), [(1000, "100,0\xa0%"), (991, "99,1\xa0%"), (0, "0,0\xa0%"), (None, "—")]
)
def test_format_percent_tenths(tenths: int | None, text: str) -> None:
    assert q.format_percent_tenths(tenths) == text


def test_recent_days_are_moscow_days_newest_first() -> None:
    last_second = NOW + 21 * 3600 - 1  # 2026-01-01 23:59:59 in Moscow
    assert q.recent_msk_days(last_second, 3) == ["2026-01-01", "2025-12-31", "2025-12-30"]
    assert q.recent_msk_days(last_second + 1, 2) == ["2026-01-02", "2026-01-01"]
    assert len(q.recent_msk_days(NOW)) == q.AVAILABILITY_DAYS == 14
    assert q.recent_msk_days(NOW, 0) == ["2026-01-01"]  # never an empty window


def test_format_clock_msk_adds_the_date_only_when_it_is_not_today() -> None:
    assert q.format_clock_msk(NOW - 60, NOW) == "02:59"
    assert q.format_clock_msk(NOW - 86400, NOW) == "31.12 03:00"
    assert q.format_clock_msk(10**15, NOW) == "—"  # out of range: no crash


GOOD = {
    "at": NOW - 100,
    "counts": {"expire_disable": 2, "unknown_user": 1},
    "samples": {"expire_disable": ["alice", "bob"]},
    "unknown_users": 3,
}


def test_a_valid_summary_is_parsed() -> None:
    parsed = q.parse_observe_summary(GOOD)
    assert parsed is not None
    assert parsed.at == NOW - 100
    assert dict(parsed.counts) == {"expire_disable": 2, "unknown_user": 1}
    assert dict(parsed.samples) == {"expire_disable": ("alice", "bob")}
    assert parsed.unknown_users == 3


@pytest.mark.parametrize("value", [None, "text", 7, [], [1], {}, {"counts": []}, {"counts": None}])
def test_a_summary_of_the_wrong_shape_is_refused(value: object) -> None:
    assert q.parse_observe_summary(value) is None


def test_garbage_inside_a_summary_is_dropped_not_trusted() -> None:
    parsed = q.parse_observe_summary(
        {
            "at": "yesterday",
            "counts": {
                "ok_class": 3,
                "Bad Key": 1,
                "negative": -1,
                "boolean": True,
                "text": "9",
                "huge": 10**12,
                "x" * 80: 1,
                7: 2,
            },
            "samples": {
                "ok_class": ["a", 5, None, "b\nc" * 40],
                "Bad Key": ["z"],
                "scalar": "alice",
            },
            "unknown_users": -4,
        }
    )
    assert parsed is not None
    assert dict(parsed.counts) == {"ok_class": 3}
    assert parsed.at is None
    assert parsed.unknown_users == 0
    names = parsed.samples["ok_class"]
    assert names[0] == "a"
    assert len(names) == 2
    assert len(names[1]) <= q.MAX_TEXT
    assert "\n" not in names[1]
    assert "Bad Key" not in parsed.samples
    assert "scalar" not in parsed.samples


def test_only_twenty_sample_names_are_kept() -> None:
    parsed = q.parse_observe_summary(
        {"counts": {"c": 40}, "samples": {"c": [f"u{i}" for i in range(40)]}}
    )
    assert parsed is not None
    assert len(parsed.samples["c"]) == q.MAX_SAMPLE_USERS == 20


@pytest.mark.parametrize(
    ("counts", "unknown", "expected"),
    [
        ({}, 0, 0),
        ({"expire_disable": 5, "probe_create": 1, "limits_clear": 9}, 0, 0),
        ({"missing_user": 2, "secret_mismatch": 1}, 0, 3),
        ({"future_class": 4}, 0, 4),
        ({"unknown_user": 1}, 5, 5),  # the summary's own figure is a lower bound
        ({"unknown_user": 7}, 5, 7),
        ({}, 2, 2),
    ],
)
def test_unexpected_count(counts: dict[str, int], unknown: int, expected: int) -> None:
    summary_ = q.ObserveSummary(at=NOW, counts=counts, samples={}, unknown_users=unknown)
    assert q.unexpected_count(summary_) == expected


def test_the_expected_classes_are_the_three_of_the_design() -> None:
    assert {"expire_disable", "probe_create", "limits_clear"} == q.EXPECTED_CLASS_NAMES


def test_the_settings_keys_match_the_ones_the_worker_writes() -> None:
    worker = pytest.importorskip("mtpanel.worker.observe")
    tick_writer = pytest.importorskip("mtpanel.domain.tick_writer")
    assert worker.OBSERVE_KEY_PREFIX == q.OBSERVE_KEY_PREFIX
    assert tick_writer.LAST_TICK_KEY == q.LAST_TICK_KEY


# --- the queries ---------------------------------------------------------------------------------


@pytest.fixture
async def env(sessionmaker: async_sessionmaker[AsyncSession]) -> WebEnv:
    return await build_env(sessionmaker)


async def read[T](env: WebEnv, call: Any) -> T:
    async with read_session(env.sm) as s:
        return await call(s)  # type: ignore[no-any-return]


async def plan_ids(env: WebEnv) -> dict[str, int]:
    async with read_session(env.sm) as s:
        return {p.code: p.id for p in (await s.scalars(select(Plan))).all()}


@pytest.mark.parametrize(
    ("beat", "alive", "age"),
    [
        (None, False, None),
        (0, True, 0),
        (5, True, 5),
        (120, True, 120),
        (121, False, 121),
        (86400, False, 86400),
        (-100, True, 0),
        (-120, True, 0),  # exactly at the limit of a clock fault is still rounding
        (-121, False, None),
    ],
)
async def test_worker_status(env: WebEnv, beat: int | None, alive: bool, age: int | None) -> None:
    await set_heartbeat(env, beat)
    status = await read(env, lambda s: q.worker_status(s, env.clock.now()))
    assert (status.alive, status.age_s) == (alive, age)
    assert (status.heartbeat_at is None) == (age is None)


@pytest.mark.parametrize(
    ("value", "beat"),
    [
        (str(NOW - 10), NOW - 10),  # digits as text are accepted
        (float(NOW - 10), NOW - 10),
        (True, NOW),  # a bool is no epoch: the row's own timestamp decides
        ("garbage", NOW),
        ([1, 2], NOW),
        (-5, NOW),
        (2**70, NOW),
    ],
)
async def test_worker_status_reads_the_value_or_falls_back_to_the_row_timestamp(
    env: WebEnv, value: object, beat: int
) -> None:
    await set_setting(
        env, "worker.heartbeat", value if isinstance(value, str) else json.dumps(value)
    )
    status = await read(env, lambda s: q.worker_status(s, env.clock.now()))
    assert status.alive
    assert status.heartbeat_at == beat


async def test_worker_status_with_an_old_row_and_a_damaged_value_is_dead(env: WebEnv) -> None:
    await set_setting(env, "worker.heartbeat", "garbage", updated_at=NOW - 1000)
    assert not (await read(env, lambda s: q.worker_status(s, NOW))).alive


async def test_online_snapshot_without_any_data(env: WebEnv) -> None:
    snap = await read(env, lambda s: q.online_snapshot(s, NOW))
    assert (snap.last_tick_at, snap.age_s, snap.fresh) == (None, None, False)
    assert (snap.users, snap.ips, snap.connections) == (0, 0, None)
    assert snap.per_node == {}


async def test_online_snapshot_counts_distinct_ips_and_sums_connections(env: WebEnv) -> None:
    world = await make_world(env)
    a, b, c = (world.user_ids[n] for n in ("alice", "bob", "carol"))
    await set_last_tick(env, 10)
    await add_live(
        env, a, ips={"1.1.1.1": [1], "2.2.2.2": [1, 2]}, per_node={"1": 2, "2": 1}, connections=4
    )
    await add_live(env, b, ips={"2.2.2.2": [2], "3.3.3.3": [2]}, per_node={"2": 2}, connections=6)
    await add_live(env, c, ips={"4.4.4.4": [1]}, per_node={"1": 1}, connections=None)
    snap = await read(env, lambda s: q.online_snapshot(s, NOW))
    assert snap.fresh
    assert (snap.users, snap.ips, snap.connections) == (3, 4, 10)
    assert snap.age_s == 10
    assert snap.per_node == {1: q.NodeLive(users=2, ips=3), 2: q.NodeLive(users=2, ips=2)}


async def test_online_snapshot_without_a_single_connection_figure_has_none(env: WebEnv) -> None:
    world = await make_world(env)
    await add_live(env, world.user_ids["alice"], connections=None)
    assert (await read(env, lambda s: q.online_snapshot(s, NOW))).connections is None


@pytest.mark.parametrize(("age", "fresh"), [(0, True), (180, True), (181, False), (7200, False)])
async def test_online_snapshot_freshness_boundary(env: WebEnv, age: int, fresh: bool) -> None:
    world = await make_world(env)
    await add_live(env, world.user_ids["alice"], age=age)
    snap = await read(env, lambda s: q.online_snapshot(s, NOW))
    assert snap.fresh is fresh
    assert snap.last_tick_at == NOW - age
    assert snap.users == (1 if fresh else 0)  # stale rows are not "now"
    assert snap.per_node == ({1: q.NodeLive(1, 1)} if fresh else {})


async def test_the_newest_evidence_of_a_tick_is_the_tick_setting_or_the_rows(env: WebEnv) -> None:
    world = await make_world(env)
    await set_last_tick(env, 20)
    await add_live(env, world.user_ids["alice"], age=100)
    snap = await read(env, lambda s: q.online_snapshot(s, NOW))
    assert snap.last_tick_at == NOW - 20  # a fresh tick with older rows
    assert snap.users == 1
    await set_last_tick(env, 500)
    snap = await read(env, lambda s: q.online_snapshot(s, NOW))
    assert snap.last_tick_at == NOW - 100  # the rows are newer than the setting
    assert snap.fresh


async def test_damaged_rows_never_break_the_snapshot(env: WebEnv) -> None:
    world = await make_world(env)
    a, b, c = (world.user_ids[n] for n in ("alice", "bob", "carol"))
    await add_live(env, a, raw=("not json", "also not"), ips={"9.9.9.9": [1], "8.8.8.8": [1]})
    await add_live(
        env, b, raw=('{"1.1.1.1": "x", "2.2.2.2": [true, -1, 0, 7]}', '{"x": 1, "7": "n"}')
    )
    await add_live(env, c, raw=("[1, 2]", "null"))
    snap = await read(env, lambda s: q.online_snapshot(s, NOW))
    assert snap.users == 3
    assert snap.ips >= 2  # the unreadable row still counts as a lower bound
    assert snap.per_node == {7: q.NodeLive(users=0, ips=1)}


async def test_node_health_excludes_removed_nodes_and_orders_by_name(env: WebEnv) -> None:
    b = await add_node(env, "b-node", "1.1.1.2", 21)
    a = await add_node(env, "a-node", "1.1.1.3", 22)
    gone = await add_node(env, "c-gone", "1.1.1.4", 23)
    await set_node(env, gone, status="removed")
    rows = await read(env, lambda s: q.list_node_health(s))
    assert [r.name for r in rows] == ["a-node", "b-node"]
    with_removed = await read(env, lambda s: q.list_node_health(s, include_removed=True))
    assert [r.name for r in with_removed] == ["a-node", "b-node", "c-gone"]
    assert {a, b} == {r.id for r in rows}


async def test_node_health_carries_the_poller_columns_and_nothing_secret(env: WebEnv) -> None:
    node_id = await add_node(env)
    await poll_ok(
        env,
        node_id,
        last_poll_error="timeout",
        fast_fail_streak=2,
        status="error",
        maintenance_until=NOW + 60,
        clock_skew_s=-3.25,
    )
    row = await read(env, lambda s: q.get_node_health(s, node_id))
    assert row is not None
    assert (row.status, row.mode, row.layout) == ("error", "observe", "managed")
    assert row.pollable
    assert row.telemt_version == "3.5.11"
    assert row.process_started_at == NOW - 3 * 86400 - 7200
    assert row.clock_skew_s == -3.25
    assert (row.last_fast_poll_ok_at, row.last_full_poll_ok_at) == (NOW - 20, NOW - 140)
    assert (row.fast_fail_streak, row.last_poll_error) == (2, "timeout")
    assert row.maintenance_until == NOW + 60
    assert not any("auth" in name for name in row.__slots__)


@pytest.mark.parametrize(
    ("status", "pollable"),
    [
        ("new", False),
        ("provisioning", False),
        ("active", True),
        ("error", True),
        ("paused", False),
        ("removed", False),
    ],
)
async def test_only_active_and_error_nodes_are_polled(
    env: WebEnv, status: str, pollable: bool
) -> None:
    node_id = await add_node(env)
    await set_node(env, node_id, status=status)
    row = await read(env, lambda s: q.get_node_health(s, node_id))
    assert row is not None
    assert row.pollable is pollable


@pytest.mark.parametrize("node_id", [0, -1, 999, 2**70, True])
async def test_an_unknown_node_is_none(env: WebEnv, node_id: int) -> None:
    await add_node(env)
    assert await read(env, lambda s: q.get_node_health(s, node_id)) is None


async def test_damaged_node_columns_are_sanitised(env: WebEnv) -> None:
    node_id = await add_node(env)
    await set_node(
        env,
        node_id,
        telemt_version="3.5.11\n" + "x" * 200,
        process_started_at=-5,
        last_fast_poll_ok_at=10**15,
        fast_fail_streak=-3,
        last_poll_error="a\tb" + "e" * 200,
    )
    row = await read(env, lambda s: q.get_node_health(s, node_id))
    assert row is not None
    assert row.telemt_version is not None
    assert len(row.telemt_version) <= q.MAX_TEXT
    assert "\n" not in row.telemt_version
    assert row.process_started_at is None
    assert row.last_fast_poll_ok_at is None
    assert row.fast_fail_streak == 0
    assert row.last_poll_error is not None
    assert len(row.last_poll_error) <= q.MAX_TEXT


async def test_node_daily_rows_only_the_requested_days_of_that_node(env: WebEnv) -> None:
    n1, n2 = await add_node(env), await add_node(env, "node-2", "1.1.1.1", 12)
    for back in (0, 1, 5, 30):
        await add_node_day(env, n1, back, restarts=back)
    await add_node_day(env, n2, 0, restarts=99)
    days = q.recent_msk_days(NOW, 14)
    rows = await read(env, lambda s: q.node_daily_rows(s, n1, days))
    # day 30 is outside the window and the other node's row is absent
    assert sorted(rows) == sorted([days[0], days[1], days[5]])
    assert rows[days[1]].restarts == 1
    assert rows[days[0]].bytes == 5 * 1024**3
    assert await read(env, lambda s: q.node_daily_rows(s, n1, [])) == {}
    assert await read(env, lambda s: q.node_daily_rows(s, 0, days)) == {}
    assert await read(env, lambda s: q.node_daily_rows(s, 999, days)) == {}


async def test_open_device_episodes(env: WebEnv) -> None:
    world = await make_world(env)
    plan = (await plan_ids(env))["m1d2"]
    a, b, c = (world.user_ids[n] for n in ("alice", "bob", "carol"))
    extras = [await add_user(env, plan, f"extra{i}") for i in range(4)]
    await add_overage(env, a, allowed=2, max_sustained=3, started_ago=100)  # excess 1
    await add_overage(env, b, allowed=2, max_sustained=6, started_ago=500)  # excess 4
    await add_overage(env, extras[0], allowed=1, max_sustained=5, started_ago=900)  # 4, older
    await add_overage(env, extras[1], allowed=3, max_sustained=4, started_ago=300)  # excess 1
    await add_overage(env, c, allowed=2, max_sustained=9, closed=True)  # closed: invisible
    await add_overage(env, extras[2], acknowledged=True, max_sustained=4, started_ago=10)  # 2
    await add_live(env, b, sustained=5, age=60)
    await add_live(env, extras[0], sustained=4, age=900)  # too old to be "now"
    summary_ = await read(env, lambda s: q.open_device_episodes(s, NOW, limit=3))
    assert summary_.open_count == 5
    # the largest excess first, ties by the older start; a (excess 1) is beyond the limit
    assert [row.user_id for row in summary_.top] == [extras[0], b, extras[2]]
    top = {row.user_id: row for row in summary_.top}
    assert top[b].sustained_now == 5
    assert top[extras[0]].sustained_now is None
    assert top[extras[2]].acknowledged
    assert top[extras[2]].sustained_now is None
    assert top[b].display_name == "Боб Петров"
    assert top[b].allowed == 2
    assert top[b].max_sustained == 6
    everything = await read(env, lambda s: q.open_device_episodes(s, NOW, limit=1000))
    assert len(everything.top) == 5
    one = await read(env, lambda s: q.open_device_episodes(s, NOW, limit=-5))
    assert len(one.top) == 1


async def test_a_deleted_user_is_flagged_and_the_system_user_is_hidden(env: WebEnv) -> None:
    world = await make_world(env)
    a, b = world.user_ids["alice"], world.user_ids["bob"]
    await add_overage(env, a)
    await add_overage(env, b)
    async with write_tx(env.sm) as s:
        await s.execute(update(User).where(User.id == a).values(status="deleted"))
        await s.execute(update(User).where(User.id == b).values(is_system=True))
    result = await read(env, lambda s: q.open_device_episodes(s, NOW))
    assert result.open_count == 1
    assert [(r.user_id, r.user_deleted) for r in result.top] == [(a, True)]


# --- alerts --------------------------------------------------------------------------------------


async def seed_alerts(env: WebEnv) -> dict[str, int]:
    now = env.clock.now()
    return {
        "crit": await add_alert(
            env,
            rule="node_api_down",
            severity="critical",
            title="c",
            first_at=now - 50,
            fired_at=now - 40,
        ),
        "warn_old": await add_alert(
            env,
            rule="node_clock_skew",
            severity="warning",
            title="wo",
            first_at=now - 900,
            fired_at=now - 900,
        ),
        "warn_new": await add_alert(
            env,
            rule="node_conn_capacity",
            severity="warning",
            title="wn",
            first_at=now - 100,
            fired_at=now - 90,
        ),
        "info": await add_alert(
            env,
            rule="version_drift",
            severity="info",
            title="i",
            first_at=now - 400,
            fired_at=now - 300,
        ),
        "pending": await add_alert(
            env,
            rule="node_not_ready",
            severity="warning",
            title="p",
            state="pending",
            first_at=now - 5,
            fired_at=None,
        ),
        "resolved": await add_alert(
            env,
            rule="backup_stale",
            subject_key="host",
            severity="critical",
            state="resolved",
            title="r",
            resolved_at=now - 1,
        ),
    }


async def test_alert_counts_are_per_severity_for_firing_and_pending_apart(env: WebEnv) -> None:
    await seed_alerts(env)
    counts = await read(env, lambda s: q.alert_counts(s))
    assert (counts.critical, counts.warning, counts.info, counts.pending) == (1, 2, 1, 1)
    assert counts.firing == 4


async def test_alert_counts_of_an_empty_table(env: WebEnv) -> None:
    counts = await read(env, lambda s: q.alert_counts(s))
    assert (counts.critical, counts.warning, counts.info, counts.pending, counts.firing) == (0,) * 5


async def test_the_newest_firing_alerts(env: WebEnv) -> None:
    ids = await seed_alerts(env)
    rows = await read(env, lambda s: q.newest_firing_alerts(s, 3))
    assert [r.id for r in rows] == [ids["crit"], ids["warn_new"], ids["info"]]  # by fire time
    assert ids["pending"] not in {r.id for r in rows}
    assert len(await read(env, lambda s: q.newest_firing_alerts(s, 500))) == 4


async def test_open_alerts_order_and_filters(env: WebEnv) -> None:
    ids = await seed_alerts(env)

    async def open_ids(**kw: Any) -> list[int]:
        rows, _ = await read(env, lambda s: q.list_open_alerts(s, **kw))
        return [r.id for r in rows]

    assert await open_ids() == [
        ids["crit"],
        ids["warn_new"],
        ids["warn_old"],
        ids["pending"],
        ids["info"],
    ]
    assert await open_ids(severity="warning") == [ids["warn_new"], ids["warn_old"], ids["pending"]]
    assert await open_ids(state="pending") == [ids["pending"]]
    assert await open_ids(state="firing", severity="warning") == [ids["warn_new"], ids["warn_old"]]
    assert await open_ids(state="resolved") == await open_ids()  # not an open state: both
    assert await open_ids(rule="version_drift") == [ids["info"]]
    assert await open_ids(rule="nothing") == []
    assert await open_ids(severity="critical", rule="version_drift") == []


async def test_open_alerts_are_bounded_and_report_the_truncation(env: WebEnv) -> None:
    for i in range(7):
        await add_alert(env, rule="device_over", subject_key=f"user:{i + 1}", title=f"t{i}")
    rows, truncated = await read(env, lambda s: q.list_open_alerts(s, limit=5))
    assert (len(rows), truncated) == (5, True)
    rows, truncated = await read(env, lambda s: q.list_open_alerts(s, limit=7))
    assert (len(rows), truncated) == (7, False)
    rows, truncated = await read(env, lambda s: q.list_open_alerts(s, limit=10**9))
    assert len(rows) == 7
    assert q.MAX_OPEN_ALERT_ROWS == 300


async def test_resolved_alerts_are_paged_newest_first(env: WebEnv) -> None:
    ids = await add_resolved_alerts(env, 25)
    await add_alert(env, title="open one")
    page1, total = await read(env, lambda s: q.list_resolved_alerts(s, page=1, page_size=10))
    assert total == 25
    assert [r.id for r in page1] == ids[:10]
    page3, _ = await read(env, lambda s: q.list_resolved_alerts(s, page=3, page_size=10))
    assert [r.id for r in page3] == ids[20:]
    beyond, total = await read(env, lambda s: q.list_resolved_alerts(s, page=99, page_size=10))
    assert (beyond, total) == ([], 25)
    clamped, _ = await read(env, lambda s: q.list_resolved_alerts(s, page=-4, page_size=0))
    assert len(clamped) == 1  # page size is at least 1
    huge, _ = await read(env, lambda s: q.list_resolved_alerts(s, page=1, page_size=10**6))
    assert len(huge) == 25  # and at most 200
    only, count = await read(env, lambda s: q.list_resolved_alerts(s, severity="info"))
    assert (only, count) == ([], 0)
    some, count = await read(env, lambda s: q.list_resolved_alerts(s, rule="node_api_down"))
    assert count == 25
    assert len(some) == 25


async def test_alert_rows_expose_state_helpers(env: WebEnv) -> None:
    ids = await seed_alerts(env)
    alert = await read(env, lambda s: q.get_alert(s, ids["crit"]))
    assert alert is not None
    assert alert.is_open
    assert not alert.is_muted(NOW)
    await add_alert(env, rule="muted_rule", muted_until=NOW + 10)
    row = (await read(env, lambda s: q.list_open_alerts(s, rule="muted_rule")))[0][0]
    assert row.is_muted(NOW)
    assert row.is_muted(NOW + 9)
    assert not row.is_muted(NOW + 10)  # the mute ends at muted_until
    resolved = await read(env, lambda s: q.get_alert(s, ids["resolved"]))
    assert resolved is not None
    assert not resolved.is_open


@pytest.mark.parametrize("alert_id", [0, -1, 999, 2**70, True])
async def test_an_unknown_alert_is_none(env: WebEnv, alert_id: int) -> None:
    await seed_alerts(env)
    assert await read(env, lambda s: q.get_alert(s, alert_id)) is None


async def test_distinct_rules(env: WebEnv) -> None:
    await seed_alerts(env)
    await add_alert(env, rule="node_api_down", subject_key="node:77", title="dup")
    rules = await read(env, lambda s: q.distinct_alert_rules(s))
    assert rules == sorted(set(rules))
    assert rules.count("node_api_down") == 1


async def test_subjects_are_resolved_with_links_only_for_objects_that_have_a_screen(
    env: WebEnv,
) -> None:
    world = await make_world(env)
    n1, alice = world.node_ids["node-1"], world.user_ids["alice"]
    entry = world.entry_ids["node-1"]
    keys = [
        f"node:{n1}", f"user:{alice}", f"entry:{entry}", "host",
        "node:999", "user:999", "entry:999", "bad key", "node:0", f"node:{2**70}",
    ]  # fmt: skip
    got = await read(env, lambda s: q.resolve_subjects(s, keys))
    assert set(got) == set(keys)
    assert got[f"node:{n1}"] == q.Subject("node", "node-1", None, f"/servers/{n1}")
    assert got[f"user:{alice}"] == q.Subject("user", "Алиса Иванова", "alice", f"/users/{alice}")
    assert got[f"entry:{entry}"].href == f"/entry-points/{entry}/edit"
    assert got["host"] == q.Subject("host", "Сервер управления", None, None)
    for gone in ("node:999", "user:999", "entry:999"):
        assert got[gone].href is None
        assert "удалён" in got[gone].label
    assert got["bad key"].kind == "other"
    assert got["bad key"].href is None
    assert all(subject.href is None for key, subject in got.items() if key.endswith(":0"))


async def test_no_link_for_a_deleted_user_a_system_user_or_a_retired_entry(env: WebEnv) -> None:
    world = await make_world(env)
    alice, bob = world.user_ids["alice"], world.user_ids["bob"]
    entry = world.entry_ids["node-1"]
    async with write_tx(env.sm) as s:
        await s.execute(update(User).where(User.id == alice).values(status="deleted"))
        await s.execute(update(User).where(User.id == bob).values(is_system=True))
        await s.execute(update(EntryPoint).where(EntryPoint.id == entry).values(retired_at=5))
    got = await read(
        env, lambda s: q.resolve_subjects(s, [f"user:{alice}", f"user:{bob}", f"entry:{entry}"])
    )
    assert all(subject.href is None for subject in got.values())
    assert got[f"user:{alice}"].label == "Алиса Иванова"  # still named


async def test_subject_resolution_is_a_bounded_number_of_queries(
    env: WebEnv, engine: AsyncEngine
) -> None:
    await make_world(env)
    keys = [f"node:{i}" for i in range(1, 900)] + [f"user:{i}" for i in range(1, 900)]
    keys += [f"entry:{i}" for i in range(1, 50)] + ["host"]
    statements: list[str] = []

    def on_execute(*args: Any) -> None:
        statements.append(str(args[2]))

    event.listen(engine.sync_engine, "before_cursor_execute", on_execute)
    try:
        got = await read(env, lambda s: q.resolve_subjects(s, keys))
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", on_execute)
    assert len(got) == len(keys)
    # the id lists are chunked: a handful of statements, never one per subject
    assert len(statements) <= 10


# --- observe entries -----------------------------------------------------------------------------


async def test_observe_entries(env: WebEnv) -> None:
    world = await make_world(env)
    n1, n2 = world.node_ids["node-1"], world.node_ids["node-2"]
    n3 = await add_node(env, "node-3", "1.1.1.3", 13)
    await set_summary(
        env, n1, summary(env, counts={"missing_user": 2}, samples={"missing_user": ["x"]})
    )
    await set_setting(env, f"observe.node.{n2}", "{broken")
    entries = await read(env, lambda s: q.load_observe_entries(s, [n1, n2, n3, 0, -4]))
    assert set(entries) == {n1, n2, n3}
    assert entries[n1].summary is not None
    assert not entries[n1].damaged
    assert entries[n1].summary.counts == {"missing_user": 2}  # type: ignore[union-attr]
    assert entries[n2].damaged
    assert entries[n2].summary is None
    assert not entries[n3].damaged
    assert entries[n3].summary is None
    assert await read(env, lambda s: q.load_observe_entries(s, [])) == {}


# --- what the real writers produce ---------------------------------------------------------------


async def test_the_readers_agree_with_the_real_writers(env: WebEnv) -> None:
    """Fill the database with ``scripts/demo_stats.py`` and read it back with these queries."""
    sys.path.insert(0, SCRIPTS)
    try:
        from demo_stats import seed_stats
    finally:
        sys.path.pop(0)

    plans = await make_plans(env)
    for i in range(14):
        await add_user(env, plans["m1d2"] if i % 3 else plans["free"], f"demo{i:02d}")
    n1 = await add_node(env, "node-1", "93.184.216.34", 11)
    n2 = await add_node(env, "node-2", "1.1.1.1", 12)
    env.clock.set(NOW + 2 * 3600)
    now = env.clock.now()
    await seed_stats(env.sm, now)

    async with read_session(env.sm) as s:
        snap = await q.online_snapshot(s, now)
        devices = await q.open_device_episodes(s, now)
        counts = await q.alert_counts(s)
        resolved, resolved_total = await q.list_resolved_alerts(s)
        opened, _ = await q.list_open_alerts(s)
        health = await q.list_node_health(s)
        days = q.recent_msk_days(now, 14)
        daily = {n: await q.node_daily_rows(s, n, days) for n in (n1, n2)}
        entries = await q.load_observe_entries(s, [n1, n2])
        subjects = await q.resolve_subjects(s, [a.subject_key for a in (*opened, *resolved)])

    assert snap.fresh
    assert snap.users > 0
    assert snap.ips > 0
    assert set(snap.per_node) <= {n1, n2}
    assert snap.per_node
    assert snap.age_s is not None
    assert snap.age_s < 60
    assert devices.open_count >= 1
    assert all(row.allowed >= 1 and row.max_sustained > row.allowed for row in devices.top)
    assert counts.warning == 2  # the clock-skew alert and the (acknowledged) capacity alert
    assert counts.critical == 0
    assert resolved_total == 1
    assert resolved[0].rule == "node_api_down"
    assert resolved[0].resolved_at is not None
    assert {a.rule for a in opened} == {"node_clock_skew", "node_conn_capacity"}
    assert any(a.acked_at is not None for a in opened)
    assert [h.name for h in health] == ["node-1", "node-2"]
    assert all(h.pollable and h.telemt_version == "3.5.11" for h in health)
    assert all(h.last_fast_poll_ok_at is not None and h.clock_skew_s is not None for h in health)
    for node_id in (n1, n2):
        assert len(daily[node_id]) == 14  # thirteen earlier days from the demo, today from ticks
        assert days[0] in daily[node_id]
        assert all(r.polls_ok > 0 for r in daily[node_id].values())
    for node_id in (n1, n2):
        entry = entries[node_id]
        assert entry.summary is not None
        assert q.unexpected_count(entry.summary) == entry.summary.counts["unknown_user"]
    assert all(subjects[a.subject_key].href is not None for a in (*opened, *resolved))
    assert all(secret not in repr(snap) for secret in SECRETS.values())


# --- review: boundaries the first tests left open ----------------------------------------------


@pytest.mark.parametrize(("age", "shown"), [(0, True), (180, True), (181, False)])
async def test_a_live_row_is_the_users_current_count_up_to_exactly_three_minutes(
    env: WebEnv, age: int, shown: bool
) -> None:
    world = await make_world(env)
    user = world.user_ids["alice"]
    await add_overage(env, user)
    await add_live(env, user, sustained=4, age=age)
    summary_ = await read(env, lambda s: q.open_device_episodes(s, NOW))
    assert summary_.top[0].sustained_now == (4 if shown else None)


async def test_a_node_count_of_zero_is_not_online_on_that_node(env: WebEnv) -> None:
    world = await make_world(env)
    await add_live(env, world.user_ids["alice"], ips={"1.1.1.1": [1]}, per_node={"1": 0, "2": 3})
    snap = await read(env, lambda s: q.online_snapshot(s, NOW))
    assert snap.per_node == {1: q.NodeLive(users=0, ips=1), 2: q.NodeLive(users=1, ips=0)}


async def test_an_unreadable_row_adds_exactly_its_own_address_count(env: WebEnv) -> None:
    world = await make_world(env)
    a, b = world.user_ids["alice"], world.user_ids["bob"]
    await add_live(env, a, raw=("not json", "{}"), ips={"9.9.9.9": [1], "8.8.8.8": [1]})
    await add_live(env, b, ips={"7.7.7.7": [1]})
    snap = await read(env, lambda s: q.online_snapshot(s, NOW))
    assert snap.ips == 3  # alice's two (a lower bound, they cannot be matched) and bob's one


async def test_a_row_without_addresses_adds_none(env: WebEnv) -> None:
    world = await make_world(env)
    await add_live(env, world.user_ids["alice"], ips={}, per_node={})
    snap = await read(env, lambda s: q.online_snapshot(s, NOW))
    assert (snap.users, snap.ips) == (1, 0)


def test_summary_counts_are_accepted_up_to_a_billion() -> None:
    parsed = q.parse_observe_summary({"counts": {"a": 10**9, "b": 10**9 + 1, "c": 0, "d": -1}})
    assert parsed is not None
    assert dict(parsed.counts) == {"a": 10**9, "c": 0}


def test_a_summary_time_of_zero_is_an_epoch_and_a_negative_one_is_not() -> None:
    zero = q.parse_observe_summary({"counts": {}, "at": 0})
    negative = q.parse_observe_summary({"counts": {}, "at": -1})
    limit = q.parse_observe_summary({"counts": {}, "at": 253_402_000_000})
    over = q.parse_observe_summary({"counts": {}, "at": 253_402_000_001})
    assert zero is not None
    assert negative is not None
    assert limit is not None
    assert over is not None
    assert (zero.at, negative.at, limit.at, over.at) == (0, None, 253_402_000_000, None)


async def test_the_open_list_has_at_least_one_row_and_says_when_it_was_cut(env: WebEnv) -> None:
    for i in range(3):
        await add_alert(env, rule="device_over", subject_key=f"user:{i + 1}", title=f"t{i}")
    for limit in (1, 0, -7):
        rows, truncated = await read(env, lambda s, n=limit: q.list_open_alerts(s, limit=n))
        assert (len(rows), truncated) == (1, True)


async def test_a_history_page_has_at_most_two_hundred_rows(env: WebEnv) -> None:
    await add_resolved_alerts(env, 205)
    page, total = await read(env, lambda s: q.list_resolved_alerts(s, page_size=10**6))
    assert (len(page), total) == (200, 205)
    page, _ = await read(env, lambda s: q.list_resolved_alerts(s, page=2, page_size=200))
    assert len(page) == 5
    page, _ = await read(env, lambda s: q.list_resolved_alerts(s, page=1, page_size=201))
    assert len(page) == 200


async def test_the_rule_options_are_bounded_by_two_hundred(env: WebEnv) -> None:
    for i in range(201):
        await add_alert(env, rule=f"rule_{i:03d}", subject_key=f"user:{i + 1}", title="t")
    rules = await read(env, lambda s: q.distinct_alert_rules(s))
    assert len(rules) == q.MAX_RULE_OPTIONS == 200
    assert rules == sorted(rules)
