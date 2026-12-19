"""Acceptance: a stopped telemt is announced, a recovered one is resolved, restarts stay quiet.

The real Worker runs against a fake telemt, a real SQLite file, a FakeClock and recording fake
channels; ``h.sim.advance`` is the only thing that moves time (design 14, M2 criteria).
"""

from __future__ import annotations

from sqlalchemy import select, update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Alert, Job, Node, Notification
from mtpanel.worker.alerting import AlertingLoop
from tests.integration.worker_runtime.conftest import Harness

TELEMT_DOWN = "API telemt не отвечает"


async def alerts_of(h: Harness, rule: str) -> list[Alert]:
    async with h.sm() as session:
        rows = await session.scalars(select(Alert).where(Alert.rule == rule).order_by(Alert.id))
        return list(rows.all())


async def all_alerts(h: Harness) -> list[Alert]:
    async with h.sm() as session:
        return list((await session.scalars(select(Alert))).all())


async def note_keys(h: Harness) -> list[str]:
    async with h.sm() as session:
        rows = await session.scalars(select(Notification.dedup_key).order_by(Notification.id))
        return list(rows.all())


# ---------------------------------------------------------------------------------------------
# "telemt stopped" -> an admin message within 4 minutes -> "telemt back" -> a resolved message
# ---------------------------------------------------------------------------------------------


async def test_stopped_telemt_is_announced_within_four_minutes_then_resolved(
    harness: Harness,
) -> None:
    h = harness
    async with h.running():
        await h.minutes(2)
        assert h.channel.delivered == []  # a healthy node says nothing
        stopped_at = h.clock.now()
        h.node.failures.down()

        await h.sim.advance(4 * 60)  # the whole allowance of design 14 (M2)
        firing = h.channel.containing(TELEMT_DOWN)
        assert len(firing) == 1, [d.body for d in h.channel.delivered]
        assert firing[0].at - stopped_at <= 4 * 60
        assert "alpha" in firing[0].body
        assert firing[0].reply_to is None
        assert len(h.channel.delivered) == 1

        # a long outage does not repeat the message (a critical one repeats after 2 hours only)
        await h.minutes(10)
        assert len(h.channel.delivered) == 1

        h.node.failures.clear()
        await h.minutes(3)
        assert len(h.channel.delivered) == 2
        resolved = h.channel.delivered[1]
        assert resolved.reply_to == firing[0].provider_id  # a reply to the original message
        assert "alpha" in resolved.body

    (alert,) = await alerts_of(h, "node_api_down")
    assert alert.state == "resolved"
    assert alert.severity == "critical"
    assert alert.notify_count == 1
    keys = await note_keys(h)
    assert keys == [f"alert:{alert.id}:fire", f"alert:{alert.id}:resolve"]
    # no network call and no channel call ever happened inside a write transaction
    assert h.transport.requests > 0
    assert h.transport.inside_write_tx == 0
    assert h.channel.during_write_tx
    assert not any(h.channel.during_write_tx)


async def test_the_alert_needs_three_failed_polls_and_not_fewer(harness: Harness) -> None:
    h = harness
    async with h.running():
        await h.minutes(1)
        h.node.failures.down()
        await h.sim.advance(2 * 60)  # two failed polls
        assert h.channel.delivered == []
        await h.sim.advance(60)  # the third
        assert len(h.channel.containing(TELEMT_DOWN)) == 1


async def test_a_single_failed_poll_raises_nothing(harness: Harness) -> None:
    h = harness
    async with h.running():
        await h.minutes(1)
        h.node.failures.http_error(503, "maestro_unavailable", endpoint="GET /v1/health", times=1)
        await h.minutes(5)
    assert h.channel.delivered == []
    assert await alerts_of(h, "node_api_down") == []


async def test_clear_checks_count_once_per_tick_through_the_whole_stack(harness: Harness) -> None:
    h = harness
    seen: list[int] = []
    original = AlertingLoop.evaluate

    async def counting(self: AlertingLoop, t: int) -> None:
        seen.append(t)
        await original(self, t)

    AlertingLoop.evaluate = counting  # type: ignore[method-assign]
    try:
        async with h.running():
            await h.minutes(1)
            h.node.failures.down()
            await h.minutes(4)
            h.node.failures.clear()
            await h.sim.advance(60)  # exactly one healthy tick
            (alert,) = await alerts_of(h, "node_api_down")
            assert (alert.state, alert.ok_streak) == ("firing", 1)
            await h.sim.advance(60)
            (alert,) = await alerts_of(h, "node_api_down")
            assert alert.state == "resolved"
    finally:
        AlertingLoop.evaluate = original  # type: ignore[method-assign]
    assert seen == sorted(set(seen))  # every tick evaluated at most once, in order
    assert len(seen) == 8


# ---------------------------------------------------------------------------------------------
# Restarts of the worker
# ---------------------------------------------------------------------------------------------


async def test_worker_restarted_twice_during_the_outage_sends_one_firing_message(
    harness: Harness,
) -> None:
    h = harness
    async with h.running():
        await h.minutes(2)
        h.node.failures.down()
        await h.minutes(5)
    assert len(h.channel.containing(TELEMT_DOWN)) == 1

    for _ in range(2):
        h.clock.advance(60)  # the worker was down for a minute
        async with h.running():  # a new process: empty memory, same database
            await h.minutes(3)
        assert len(h.channel.containing(TELEMT_DOWN)) == 1

    (alert,) = await alerts_of(h, "node_api_down")
    assert (alert.state, alert.notify_count) == ("firing", 1)
    assert [k for k in await note_keys(h) if k.endswith(":fire")] == [f"alert:{alert.id}:fire"]

    h.node.failures.clear()
    h.clock.advance(60)
    async with h.running():
        await h.minutes(3)
    assert len(h.channel.delivered) == 2  # one firing, one resolved
    assert h.channel.delivered[1].reply_to == h.channel.delivered[0].provider_id


async def test_a_message_queued_before_a_crash_is_delivered_after_the_restart(
    harness: Harness,
) -> None:
    h = harness
    h.channel.down = True  # Telegram is unreachable while the alert fires
    async with h.running():
        await h.minutes(1)
        h.node.failures.down()
        await h.minutes(5)
    assert h.channel.delivered == []
    async with h.sm() as session:
        (queued,) = (await session.scalars(select(Notification))).all()
        assert queued.status == "pending"
        assert queued.attempts >= 1
    h.channel.down = False
    h.clock.advance(3600)  # past every retry delay
    async with h.running():
        await h.sim.advance(30)
    assert len(h.channel.containing(TELEMT_DOWN)) == 1


# ---------------------------------------------------------------------------------------------
# Other alerts through the same stack
# ---------------------------------------------------------------------------------------------


async def test_a_host_that_does_not_answer_ssh_either_is_unreachable(harness: Harness) -> None:
    h = harness
    h.ssh_reachable = False
    async with h.running():
        await h.minutes(1)
        h.node.failures.down()
        await h.minutes(4)
    rules = sorted(a.rule for a in await all_alerts(h))
    assert rules == ["node_api_down", "node_unreachable"]
    assert len(h.channel.delivered) == 2


async def test_an_unexplained_telemt_restart_is_reported_once(harness: Harness) -> None:
    h = harness
    async with h.running():
        await h.minutes(2)
        h.clock.advance(1)
        h.node.state.restart_process()
        await h.minutes(3)
    (event,) = await alerts_of(h, "node_restarted")
    assert (event.severity, event.state) == ("info", "resolved")
    assert len(h.channel.containing("перезапущен")) == 1


async def test_a_restart_explained_by_a_job_of_ours_is_not_reported(harness: Harness) -> None:
    h = harness
    async with h.running():
        await h.minutes(2)
        async with write_tx(h.sm) as session:
            session.add(
                Job(
                    kind="node.upgrade",
                    payload_json="{}",
                    node_id=h.node_id,
                    status="running",
                    run_after=0,
                    created_at=0,
                    created_by="test",
                )
            )
        h.clock.advance(1)
        h.node.state.restart_process()
        await h.minutes(3)
    assert await alerts_of(h, "node_restarted") == []
    assert h.channel.delivered == []


async def test_node_in_maintenance_alerts_nothing(harness: Harness) -> None:
    h = harness
    async with write_tx(h.sm) as session:
        await session.execute(
            update(Node).where(Node.id == h.node_id).values(maintenance_until=h.clock.now() + 3600)
        )
    async with h.running():
        await h.minutes(1)
        h.node.failures.down()
        await h.minutes(10)
    assert h.channel.delivered == []
