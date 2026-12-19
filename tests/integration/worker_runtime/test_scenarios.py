"""Acceptance: device overages, the daily jobs and secret hygiene through the whole worker."""

from __future__ import annotations

import logging
import sqlite3

import pytest
from sqlalchemy import select

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Alert, Notification, Plan, Setting, User
from mtpanel.worker.hostinfo import read_setting
from tests.integration.worker_runtime.conftest import Harness
from tests.unit.test_worker_daily import msk
from tests.unit.test_worker_runtime_support import FAKE_SECRET, FAKE_TOKEN


async def alerts_of(h: Harness, rule: str) -> list[Alert]:
    async with h.sm() as session:
        rows = await session.scalars(select(Alert).where(Alert.rule == rule).order_by(Alert.id))
        return list(rows.all())


async def note_keys(h: Harness) -> list[str]:
    async with h.sm() as session:
        rows = await session.scalars(select(Notification.dedup_key).order_by(Notification.id))
        return list(rows.all())


# ---------------------------------------------------------------------------------------------
# Device overage (design 6.3) through the real poller and the enqueue callback
# ---------------------------------------------------------------------------------------------


async def make_overage_user(h: Harness) -> int:
    now = h.clock.now()
    async with write_tx(h.sm) as session:
        plan = Plan(
            code="two",
            name="Два устройства",
            kind="paid",
            devices=2,
            created_at=now,
            updated_at=now,
        )
        session.add(plan)
        await session.flush()
        user = User(
            username="alice",
            display_name="Алиса",
            status="active",
            plan_id=plan.id,
            secret=FAKE_SECRET,
            created_at=now,
            updated_at=now,
        )
        session.add(user)
        await session.flush()
        return user.id


async def test_three_sustained_devices_on_a_two_device_plan_notify_exactly_once(
    harness: Harness,
) -> None:
    h = harness
    await make_overage_user(h)
    h.node.state.add_user("alice", FAKE_SECRET)
    h.node.state.set_active_ips("alice", ["198.51.100.1", "198.51.100.2", "198.51.100.3"])
    async with h.running():
        await h.minutes(9)  # 10 ticks: the sustained window (11) is not full yet
        assert h.channel.containing("Алиса") == []
        await h.minutes(10)
        notes = h.channel.containing("Алиса")
        assert len(notes) == 1
        assert "3" in notes[0].body
    keys = [k for k in await note_keys(h) if k.startswith("devover:")]
    assert len(keys) == 1
    assert ":max:" not in keys[0]
    open_alerts = await alerts_of(h, "device_over")
    assert [a.state for a in open_alerts] == ["firing"]  # mirrored for the UI, but silent
    assert open_alerts[0].notify_count == 0


async def test_two_devices_on_a_two_device_plan_notify_nobody(harness: Harness) -> None:
    h = harness
    await make_overage_user(h)
    h.node.state.add_user("alice", FAKE_SECRET)
    h.node.state.set_active_ips("alice", ["198.51.100.1", "198.51.100.2"])
    async with h.running():
        await h.minutes(20)
    assert h.channel.delivered == []


async def test_growth_of_the_overage_announces_once_more(harness: Harness) -> None:
    h = harness
    await make_overage_user(h)
    h.node.state.add_user("alice", FAKE_SECRET)
    h.node.state.set_active_ips("alice", ["198.51.100.1", "198.51.100.2", "198.51.100.3"])
    async with h.running():
        await h.minutes(13)
        h.node.state.set_active_ips(
            "alice", ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"]
        )
        await h.minutes(13)
    keys = [k for k in await note_keys(h) if k.startswith("devover:")]
    assert len(keys) == 2
    assert keys[1].endswith(":max:4")
    assert len(h.channel.containing("Алиса")) == 2


# ---------------------------------------------------------------------------------------------
# Retention and the digest through the worker
# ---------------------------------------------------------------------------------------------


async def test_daily_jobs_run_at_4_and_10_msk_and_not_again_after_a_restart(
    harness: Harness,
) -> None:
    h = harness
    h.clock.set(msk(2026, 1, 1, 3, 58))
    async with h.running():
        await h.minutes(4)  # past 04:00
    async with h.sm() as session:
        assert await read_setting(session, "daily.last_day.prune_jobs") == "2026-01-01"
        assert await read_setting(session, "daily.last_day.digest") is None
    assert h.channel.delivered == []

    h.clock.set(msk(2026, 1, 1, 9, 58))
    async with h.running():
        await h.minutes(4)  # past 10:00
    digests = [k for k in await note_keys(h) if k.startswith("digest:")]
    assert digests == ["digest:2026-01-01"]
    sent_before = len(h.channel.delivered)
    assert sent_before == 1

    h.clock.set(msk(2026, 1, 1, 15, 0))  # a restart in the afternoon repeats nothing
    async with h.running():
        await h.minutes(5)
    assert [k for k in await note_keys(h) if k.startswith("digest:")] == digests
    assert len(h.channel.delivered) == sent_before


# ---------------------------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------------------------


async def test_no_secret_reaches_the_logs_the_database_or_the_messages(
    harness: Harness, caplog: pytest.LogCaptureFixture
) -> None:
    h = harness
    now = h.clock.now()
    async with write_tx(h.sm) as session:
        session.add(
            User(
                username="carol",
                display_name="Carol",
                status="active",
                secret=FAKE_SECRET,
                created_at=now,
                updated_at=now,
            )
        )
    h.node.state.add_user("carol", FAKE_SECRET)
    caplog.set_level(logging.DEBUG)
    async with h.running():
        await h.minutes(2)
        h.node.failures.down()
        await h.minutes(5)
        h.node.failures.clear()
        await h.minutes(3)
    header = h.node.auth_header
    assert header is not None
    planted = [header, FAKE_TOKEN, FAKE_TOKEN.split(":")[1], FAKE_SECRET]
    for secret in planted:
        assert secret not in caplog.text, secret
        for delivered in h.channel.delivered:
            assert secret not in delivered.body
    assert any(c.bot_token == FAKE_TOKEN for c in h.config_seen)  # the factory did get the token

    connection = sqlite3.connect(h.db_path)
    try:
        for table, columns in {
            "settings": ("key", "value_json"),
            "notifications": ("subject", "body", "context_json", "last_error", "recipient"),
            "alerts": ("title", "details_json"),
            "audit_log": ("summary", "diff_json"),
            "nodes": ("last_poll_error", "facts_json", "notes"),
            "node_user_state": ("last_error", "obs_secret_fp"),
        }.items():
            for row in connection.execute(f"SELECT {', '.join(columns)} FROM {table}"):
                text = " ".join(str(value) for value in row if value is not None)
                for secret in planted:
                    assert secret not in text, (table, secret)
    finally:
        connection.close()


async def test_settings_hold_only_the_documented_worker_keys(harness: Harness) -> None:
    h = harness
    async with h.running():
        await h.minutes(2)
    async with h.sm() as session:
        keys = set((await session.scalars(select(Setting.key))).all())
    assert "worker.heartbeat" in keys
    assert "telegram.bot_token" in keys
    assert {k for k in keys if k.startswith("alerts.")} == set()
