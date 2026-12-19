# ruff: noqa: F811  (fixtures imported by name are used as arguments)
"""Alerting events that are not rule lifecycles: ``node_restarted`` and device-overage messages."""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import DeviceOverage, Job, Setting
from mtpanel.domain.devices import OverageClosed, OverageEscalated, OverageOpened
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.domain.tick_writer import OverageRecord
from mtpanel.timeutil import FakeClock
from mtpanel.worker.alerting import (
    RESTART_RULE,
    RESTART_SEEN_KEY,
    AlertingLoop,
    load_restart_baseline,
)
from mtpanel.worker.hostinfo import read_setting, write_setting
from mtpanel.worker.state import WorkerState
from tests.unit.test_worker_alerting import (  # noqa: F401
    TICK,
    advance_and_evaluate,
    clock,
    loop,
    rule_alerts,
    set_node,
    state,
    store,
    tick,
)
from tests.unit.test_worker_runtime_support import (
    ADMIN,
    T0,
    add_node,
    add_user,
    admin_recipients,
    notifications,
)

# ---------------------------------------------------------------------------------------------
# node_restarted
# ---------------------------------------------------------------------------------------------


async def test_first_observation_only_records_the_baseline(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, process_started_at=1000)
    await loop.evaluate(tick(clock))
    assert await rule_alerts(sessionmaker, RESTART_RULE) == []
    async with sessionmaker() as session:
        assert await load_restart_baseline(session) == {node_id: 1000}


async def test_unexplained_restart_raises_one_info_event_with_a_message(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, name="alpha", process_started_at=1000)
    await loop.evaluate(tick(clock))
    await set_node(sessionmaker, node_id, process_started_at=2000)
    await advance_and_evaluate(loop, clock)
    (alert,) = await rule_alerts(sessionmaker, RESTART_RULE)
    assert alert.severity == "info"
    assert alert.state == "resolved"  # an event, never an open alert
    assert alert.subject_key == f"node:{node_id}"
    assert "alpha" in alert.title
    assert loop.last_report is not None
    assert loop.last_report.restarts == (node_id,)
    keys = [n.dedup_key for n in await notifications(sessionmaker)]
    assert keys == [f"alert:{alert.id}:fire"]
    # the next ticks do not repeat it
    await advance_and_evaluate(loop, clock)
    await advance_and_evaluate(loop, clock)
    assert len(await rule_alerts(sessionmaker, RESTART_RULE)) == 1
    assert len(await notifications(sessionmaker)) == 1


async def test_restart_is_not_announced_twice_after_a_worker_restart(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, process_started_at=1000)
    await AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients).evaluate(tick(clock))
    await set_node(sessionmaker, node_id, process_started_at=2000)
    clock.advance(TICK)
    await AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients).evaluate(tick(clock))
    clock.advance(TICK)  # a new worker process sees the same value
    await AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients).evaluate(tick(clock))
    assert len(await rule_alerts(sessionmaker, RESTART_RULE)) == 1


async def test_restart_while_the_worker_was_down_is_reported_at_start(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, process_started_at=1000)
    await AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients).evaluate(tick(clock))
    await set_node(sessionmaker, node_id, process_started_at=1500)  # nobody was watching
    clock.advance(TICK)
    await AlertingLoop(sessionmaker, WorkerState(), clock, admin_recipients).evaluate(tick(clock))
    assert len(await rule_alerts(sessionmaker, RESTART_RULE)) == 1


@pytest.mark.parametrize(
    ("job", "explains"),
    [
        ({"kind": "node.upgrade", "status": "running"}, True),
        ({"kind": "node.config", "status": "queued"}, True),
        ({"kind": "node.upgrade", "status": "succeeded", "finished_at": T0 - 600 + 60}, True),
        ({"kind": "node.upgrade", "status": "failed", "finished_at": T0 - 600 + 60}, True),
        ({"kind": "node.upgrade", "status": "succeeded", "finished_at": T0 - 540 - 61}, False),
        ({"kind": "node.check", "status": "running"}, False),  # read-only: cannot restart telemt
        ({"kind": "release.fetch", "status": "running"}, False),
        ({"kind": "node.upgrade", "status": "cancelled", "finished_at": T0}, False),
    ],
)
async def test_a_job_of_ours_on_the_node_explains_the_restart(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    clock: FakeClock,
    job: dict[str, Any],
    explains: bool,
) -> None:
    node_id = await add_node(sessionmaker, process_started_at=1000)
    await loop.evaluate(tick(clock))
    async with write_tx(sessionmaker) as session:
        session.add(
            Job(
                payload_json="{}",
                node_id=node_id,
                run_after=T0,
                created_at=T0 - 5000,
                created_by="t",
                **job,
            )
        )
    await set_node(sessionmaker, node_id, process_started_at=2000)
    await advance_and_evaluate(loop, clock)  # now = T0 + 60
    assert (len(await rule_alerts(sessionmaker, RESTART_RULE)) == 0) is explains
    async with sessionmaker() as session:  # the baseline moved either way
        assert await load_restart_baseline(session) == {node_id: 2000}


async def test_job_finished_exactly_ten_minutes_ago_still_explains(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, process_started_at=1000)
    await loop.evaluate(tick(clock))
    clock.advance(TICK)
    now = clock.now()
    async with write_tx(sessionmaker) as session:
        session.add(
            Job(
                kind="node.upgrade",
                payload_json="{}",
                node_id=node_id,
                status="succeeded",
                run_after=0,
                created_at=0,
                created_by="t",
                finished_at=now - 600,
            )
        )
    await set_node(sessionmaker, node_id, process_started_at=2000)
    await loop.evaluate(tick(clock))
    assert await rule_alerts(sessionmaker, RESTART_RULE) == []


async def test_job_finished_just_over_ten_minutes_ago_does_not_explain(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, process_started_at=1000)
    await loop.evaluate(tick(clock))
    clock.advance(TICK)
    now = clock.now()
    async with write_tx(sessionmaker) as session:
        session.add(
            Job(
                kind="node.upgrade",
                payload_json="{}",
                node_id=node_id,
                status="succeeded",
                run_after=0,
                created_at=0,
                created_by="t",
                finished_at=now - 601,
            )
        )
    await set_node(sessionmaker, node_id, process_started_at=2000)
    await loop.evaluate(tick(clock))
    assert len(await rule_alerts(sessionmaker, RESTART_RULE)) == 1


async def test_a_job_on_another_node_does_not_explain(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, process_started_at=1000)
    other = await add_node(sessionmaker)
    await loop.evaluate(tick(clock))
    async with write_tx(sessionmaker) as session:
        session.add(
            Job(
                kind="node.upgrade",
                payload_json="{}",
                node_id=other,
                status="running",
                run_after=0,
                created_at=0,
                created_by="t",
            )
        )
    await set_node(sessionmaker, node_id, process_started_at=2000)
    await advance_and_evaluate(loop, clock)
    assert len(await rule_alerts(sessionmaker, RESTART_RULE)) == 1


async def test_a_start_time_going_backwards_is_not_a_restart(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, process_started_at=2000)
    await loop.evaluate(tick(clock))
    await set_node(sessionmaker, node_id, process_started_at=1000)
    await advance_and_evaluate(loop, clock)
    assert await rule_alerts(sessionmaker, RESTART_RULE) == []
    async with sessionmaker() as session:
        assert await load_restart_baseline(session) == {node_id: 1000}


async def test_paused_nodes_and_unknown_start_times_are_skipped(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    paused = await add_node(sessionmaker, status="paused", process_started_at=1000)
    unknown = await add_node(sessionmaker, process_started_at=None)
    await loop.evaluate(tick(clock))
    await set_node(sessionmaker, paused, process_started_at=5000)
    await set_node(sessionmaker, unknown, process_started_at=5000)
    await advance_and_evaluate(loop, clock)
    assert await rule_alerts(sessionmaker, RESTART_RULE) == []
    async with sessionmaker() as session:
        assert await load_restart_baseline(session) == {unknown: 5000}


async def test_baseline_of_a_deleted_node_is_pruned_and_garbage_is_ignored(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop, clock: FakeClock
) -> None:
    node_id = await add_node(sessionmaker, process_started_at=1000)
    async with write_tx(sessionmaker) as session:
        await write_setting(
            session,
            RESTART_SEEN_KEY,
            {"999": 5, "x": 1, str(node_id): True, "-3": 4},
            now=T0,
        )
    await loop.evaluate(tick(clock))
    async with sessionmaker() as session:
        assert await load_restart_baseline(session) == {node_id: 1000}
        raw = await read_setting(session, RESTART_SEEN_KEY)
    assert raw == {str(node_id): 1000}


async def test_restart_baseline_key_is_not_an_alerts_setting(
    sessionmaker: async_sessionmaker[AsyncSession],
    loop: AlertingLoop,
    clock: FakeClock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await add_node(sessionmaker, process_started_at=1000)
    caplog.set_level(logging.WARNING)
    await loop.evaluate(tick(clock))
    async with sessionmaker() as session:
        assert (await session.get(Setting, RESTART_SEEN_KEY)) is not None
    assert not [r for r in caplog.records if "unknown setting" in r.getMessage()]
    assert not RESTART_SEEN_KEY.startswith("alerts.")


# ---------------------------------------------------------------------------------------------
# enqueue_overage
# ---------------------------------------------------------------------------------------------


async def episode(
    sm: async_sessionmaker[AsyncSession], user_id: int, *, started: int = T0 - 600
) -> int:
    async with write_tx(sm) as session:
        row = DeviceOverage(user_id=user_id, started_at=started, allowed=2, max_sustained=3)
        session.add(row)
        await session.flush()
        return row.id


async def test_opened_overage_queues_devover_message(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop
) -> None:
    user_id = await add_user(sessionmaker, username="alice", display_name="Alice A")
    episode_id = await episode(sessionmaker, user_id)
    record = OverageRecord(
        OverageOpened(user_id=user_id, t=T0, allowed=2, sustained=3),
        episode_id,
        f"devover:{episode_id}",
    )
    async with write_tx(sessionmaker) as session:
        await loop.enqueue_overage(session, record)
    (note,) = await notifications(sessionmaker)
    assert note.dedup_key == f"devover:{episode_id}"
    assert note.template_key == "admin.device_over"
    assert note.channel == "tg_admin"
    assert note.user_id == user_id
    assert "Alice A" in note.body
    assert json.loads(note.context_json)["devices"] == 3
    # the same record again is a no-op
    async with write_tx(sessionmaker) as session:
        await loop.enqueue_overage(session, record)
    assert len(await notifications(sessionmaker)) == 1


async def test_escalated_overage_uses_the_max_key_and_the_new_number(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop
) -> None:
    user_id = await add_user(sessionmaker, username="alice")
    episode_id = await episode(sessionmaker, user_id, started=T0 - 1234)
    record = OverageRecord(
        OverageEscalated(user_id=user_id, t=T0, allowed=2, sustained=5, previous_max=3),
        episode_id,
        f"devover:{episode_id}:max:5",
    )
    async with write_tx(sessionmaker) as session:
        await loop.enqueue_overage(session, record)
    (note,) = await notifications(sessionmaker)
    assert note.dedup_key == f"devover:{episode_id}:max:5"
    context = json.loads(note.context_json)
    assert context["devices"] == 5
    assert context["escalated"] is True


async def test_the_episode_start_time_comes_from_the_database_row(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop
) -> None:
    user_id = await add_user(sessionmaker, username="alice")
    episode_id = await episode(sessionmaker, user_id, started=T0 - 7200)
    record = OverageRecord(
        OverageEscalated(user_id=user_id, t=T0, allowed=2, sustained=4, previous_max=3),
        episode_id,
        f"devover:{episode_id}:max:4",
    )
    async with write_tx(sessionmaker) as session:
        await loop.enqueue_overage(session, record)
    (note,) = await notifications(sessionmaker)
    from mtpanel.i18n.ru import format_dt_msk

    assert json.loads(note.context_json)["since_text"] == format_dt_msk(T0 - 7200)


async def test_closed_overage_sends_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop
) -> None:
    user_id = await add_user(sessionmaker)
    episode_id = await episode(sessionmaker, user_id)
    closed = OverageClosed(
        user_id=user_id,
        t=T0,
        reason="below",  # type: ignore[arg-type]
        allowed=2,
        max_sustained=3,
        below_since=1,
    )
    async with write_tx(sessionmaker) as session:
        await loop.enqueue_overage(session, OverageRecord(closed, episode_id, None))
    assert await notifications(sessionmaker) == []


async def test_overage_of_an_unknown_user_still_notifies_with_the_id(
    sessionmaker: async_sessionmaker[AsyncSession], loop: AlertingLoop
) -> None:
    record = OverageRecord(OverageOpened(user_id=321, t=T0, allowed=1, sustained=2), 7, "devover:7")
    async with write_tx(sessionmaker) as session:
        await loop.enqueue_overage(session, record)
    (note,) = await notifications(sessionmaker)
    assert "#321" in note.body
    assert note.dedup_key == "devover:7"


async def test_overage_without_recipient_queues_nothing(
    sessionmaker: async_sessionmaker[AsyncSession], state: WorkerState, clock: FakeClock
) -> None:
    loop = AlertingLoop(sessionmaker, state, clock, AdminRecipients)
    user_id = await add_user(sessionmaker)
    record = OverageRecord(
        OverageOpened(user_id=user_id, t=T0, allowed=1, sustained=2), 1, "devover:1"
    )
    async with write_tx(sessionmaker) as session:
        await loop.enqueue_overage(session, record)
    assert await notifications(sessionmaker) == []


def test_the_default_recipient_fixture_has_telegram() -> None:
    assert ADMIN.primary() == ("tg_admin", "123456789")
