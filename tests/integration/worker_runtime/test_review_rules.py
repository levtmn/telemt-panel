"""Review round 1: every M2 alert rule of design 9.4 is reachable end to end.

The real worker (pollers, alerting loop, sender, hostinfo) runs against the fake telemt, a real
SQLite file and virtual time. Each scenario drives the world into the state of one rule, expects
exactly one admin message, and (where the design says so) the clearing.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import pytest
from sqlalchemy import select, update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Alert, Backup, EntryPoint, Node, Notification
from mtpanel.timeutil import FakeClock
from mtpanel.worker import hostinfo
from mtpanel.worker.hostinfo import DiskUsage, write_setting
from mtpanel.worker.runtime import Worker
from tests.integration.worker_runtime.conftest import LOOP_COUNT, Harness
from tests.unit.test_worker_runtime_support import FAKE_SECRET, add_user


class OffsetClock:
    """The node's own clock: the panel's clock plus a fixed offset (a node with a wrong time)."""

    def __init__(self, base: FakeClock, offset: int) -> None:
        self._base = base
        self.offset = offset

    def now(self) -> int:
        return self._base.now() + self.offset


@asynccontextmanager
async def running(h: Harness, *, disk: DiskUsage | None = None) -> AsyncIterator[Worker]:
    worker = h.new_worker()
    if disk is not None:
        worker.hostinfo._disk_usage = lambda _path: disk
    task = asyncio.create_task(worker.run())
    try:
        await h.sim.until_sleeping(LOOP_COUNT)
        yield worker
    finally:
        worker.stop()
        await asyncio.wait_for(task, timeout=15)


async def rule_alerts(h: Harness, rule: str) -> list[Alert]:
    async with h.sm() as session:
        rows = await session.scalars(select(Alert).where(Alert.rule == rule).order_by(Alert.id))
        return list(rows.all())


async def only_alert(h: Harness, rule: str) -> Alert:
    (alert,) = await rule_alerts(h, rule)
    return alert


def messages(h: Harness, text: str) -> int:
    return len(h.channel.containing(text))


# ---------------------------------------------------------------------------------------------
# node_not_ready: ready=false for more than 5 minutes -> warning; ready for 2 minutes -> resolved
# ---------------------------------------------------------------------------------------------

NOT_READY = "не готов принимать соединения"


async def test_node_not_ready_fires_after_five_minutes_and_clears_after_two_ready(
    harness: Harness,
) -> None:
    h = harness
    async with running(h):
        await h.minutes(2)
        h.node.state.set_ready(admission_open=False)
        await h.sim.advance(4 * 60)
        assert messages(h, NOT_READY) == 0  # not yet five minutes
        await h.sim.advance(3 * 60)
        assert messages(h, NOT_READY) == 1
        alert = await only_alert(h, "node_not_ready")
        assert (alert.state, alert.severity) == ("firing", "warning")
        await h.minutes(5)
        assert messages(h, NOT_READY) == 1  # no repeat of a warning

        h.node.state.set_ready(admission_open=True)
        await h.sim.advance(60)
        assert (await only_alert(h, "node_not_ready")).state == "firing"  # ready for 1 minute
        await h.sim.advance(3 * 60)
    assert (await only_alert(h, "node_not_ready")).state == "resolved"
    assert len(h.channel.delivered) == 2


async def test_a_blip_of_not_ready_shorter_than_five_minutes_raises_nothing(
    harness: Harness,
) -> None:
    h = harness
    async with running(h):
        await h.minutes(1)
        h.node.state.set_ready(admission_open=False)
        await h.minutes(3)
        h.node.state.set_ready(admission_open=True)
        await h.minutes(8)
    assert h.channel.delivered == []


# ---------------------------------------------------------------------------------------------
# node_clock_skew: |skew| > 10 s warning, > 60 s critical; < 5 s clears
# ---------------------------------------------------------------------------------------------

SKEW = "часы расходятся"


async def test_node_clock_skew_is_critical_above_a_minute_and_clears_when_fixed(
    harness: Harness,
) -> None:
    h = harness
    clock = OffsetClock(h.clock, 0)
    h.node.state.clock = clock  # type: ignore[assignment]
    async with running(h):
        await h.minutes(2)
        assert h.channel.delivered == []
        clock.offset = 90  # the node is ninety seconds ahead of the panel
        await h.minutes(2)
        assert messages(h, SKEW) == 1
        alert = await only_alert(h, "node_clock_skew")
        assert (alert.state, alert.severity) == ("firing", "critical")
        assert "+90" in h.channel.containing(SKEW)[0].body or "90" in h.channel.delivered[0].body
        await h.minutes(5)
        assert messages(h, SKEW) == 1

        clock.offset = 0
        await h.minutes(3)
    assert (await only_alert(h, "node_clock_skew")).state == "resolved"
    assert len(h.channel.delivered) == 2


async def test_a_skew_in_the_dead_band_between_five_and_ten_seconds_says_nothing(
    harness: Harness,
) -> None:
    h = harness
    clock = OffsetClock(h.clock, 8)
    h.node.state.clock = clock  # type: ignore[assignment]
    async with running(h):
        await h.minutes(6)
    assert h.channel.delivered == []
    assert await rule_alerts(h, "node_clock_skew") == []


async def test_a_negative_skew_counts_by_its_magnitude(harness: Harness) -> None:
    h = harness
    clock = OffsetClock(h.clock, -30)
    h.node.state.clock = clock  # type: ignore[assignment]
    async with running(h):
        await h.minutes(3)
    alert = await only_alert(h, "node_clock_skew")
    assert (alert.state, alert.severity) == ("firing", "warning")


# ---------------------------------------------------------------------------------------------
# node_conn_capacity: > 80 % of max_connections -> warning; < 70 % clears
# ---------------------------------------------------------------------------------------------

CAPACITY = "соединений"


async def test_node_conn_capacity_fires_above_eighty_percent_and_clears_below_seventy(
    harness: Harness,
) -> None:
    h = harness
    async with write_tx(h.sm) as session:
        await session.execute(update(Node).where(Node.id == h.node_id).values(max_connections=100))
    await add_user(h.sm, username="alice")  # known to the panel: not an unknown user
    h.node.state.add_user("alice", FAKE_SECRET)
    h.node.state.set_connections("alice", 80)  # exactly 80 %: not above
    async with running(h):
        await h.minutes(6)  # two full polls
        assert await rule_alerts(h, "node_conn_capacity") == [] or all(
            a.state == "resolved" for a in await rule_alerts(h, "node_conn_capacity")
        )
        assert h.channel.delivered == []
        h.node.state.set_connections("alice", 85)
        await h.minutes(6)
        assert messages(h, "занято 85,0 %") == 1
        alert = await only_alert(h, "node_conn_capacity")
        assert (alert.state, alert.severity) == ("firing", "warning")

        h.node.state.set_connections("alice", 75)  # the dead band: stays firing
        await h.minutes(11)
        assert (await only_alert(h, "node_conn_capacity")).state == "firing"

        h.node.state.set_connections("alice", 69)
        await h.minutes(11)
    assert (await only_alert(h, "node_conn_capacity")).state == "resolved"
    assert len(h.channel.delivered) == 2


# ---------------------------------------------------------------------------------------------
# version_drift: version != pinned for more than 10 minutes -> warning; match clears
# ---------------------------------------------------------------------------------------------

DRIFT = "версия telemt"


async def test_version_drift_fires_after_ten_minutes_and_clears_on_a_match(
    harness: Harness,
) -> None:
    h = harness
    async with write_tx(h.sm) as session:
        await write_setting(session, "telemt.pinned_version", "9.9.9", now=h.clock.now())
    async with running(h):
        await h.minutes(9)
        assert messages(h, DRIFT) == 0
        await h.minutes(3)
        assert messages(h, DRIFT) == 1
        assert "3.5.11" in h.channel.containing(DRIFT)[0].body
        assert "9.9.9" in h.channel.containing(DRIFT)[0].body
        async with write_tx(h.sm) as session:
            await write_setting(session, "telemt.pinned_version", "3.5.11", now=h.clock.now())
        await h.minutes(3)
    assert (await only_alert(h, "version_drift")).state == "resolved"


async def test_no_pinned_version_means_no_drift(harness: Harness) -> None:
    h = harness
    async with running(h):
        await h.minutes(15)
    assert await rule_alerts(h, "version_drift") == []


# ---------------------------------------------------------------------------------------------
# entry_sni_missing: an entry point whose tls_domain the node does not allow -> critical
# ---------------------------------------------------------------------------------------------

SNI = "не разрешён на узле"


async def add_entry(h: Harness, **fields: object) -> int:
    now = h.clock.now()
    values: dict[str, object] = {
        "node_id": h.node_id,
        "kind": "direct",
        "label": "second",
        "host": "203.0.113.10",
        "port": 8443,
        "tls_domain": "tls.example.com",
        "created_at": now,
        "updated_at": now,
    }
    values.update(fields)
    async with write_tx(h.sm) as session:
        entry = EntryPoint(**values)
        session.add(entry)
        await session.flush()
        return entry.id


async def test_entry_sni_missing_is_critical_and_clears_when_the_node_allows_the_domain(
    harness: Harness,
) -> None:
    h = harness
    entry_id = await add_entry(h, label="broken", tls_domain="blocked.example.org")
    async with running(h):
        await h.sim.advance(10)  # the start-up round fetches the node's config
        await h.minutes(3)
        assert messages(h, SNI) == 1
        alert = await only_alert(h, "entry_sni_missing")
        assert (alert.state, alert.severity) == ("firing", "critical")
        assert alert.subject_key == f"entry:{entry_id}"
        assert "blocked.example.org" in h.channel.containing(SNI)[0].body

        h.node.state.set_tls_domains("tls.example.com", ["blocked.example.org"])
        # the node's allowed domains are re-read once an hour
        await h.minutes(65)
    assert (await only_alert(h, "entry_sni_missing")).state == "resolved"


async def test_an_allowed_domain_with_another_case_is_fine(harness: Harness) -> None:
    h = harness
    await add_entry(h, label="loud", tls_domain="TLS.Example.COM.")
    async with running(h):
        await h.minutes(8)
    assert h.channel.delivered == []


# ---------------------------------------------------------------------------------------------
# proxy_protocol_misconfig: a mirror's own address among the active IPs -> warning
# ---------------------------------------------------------------------------------------------

PROXY = "PROXY protocol не работает"
MIRROR_IP = "198.51.100.200"


async def test_proxy_protocol_misconfig_fires_at_once_and_clears_after_an_hour(
    harness: Harness,
) -> None:
    h = harness
    mirror_id = await add_entry(
        h, label="mirror-1", kind="mirror", host="mirror.example.org", mirror_source_ip=MIRROR_IP
    )
    await add_user(h.sm, username="alice")  # known to the panel: not an unknown user
    h.node.state.add_user("alice", FAKE_SECRET)
    h.node.state.set_active_ips("alice", ["198.51.100.5", MIRROR_IP])
    async with running(h):
        await h.minutes(2)
        assert messages(h, PROXY) == 1
        alert = await only_alert(h, "proxy_protocol_misconfig")
        assert (alert.state, alert.severity) == ("firing", "warning")
        assert alert.subject_key == f"entry:{mirror_id}"
        # the mirror's address is not a device: the user is one device, not an overage
        assert await rule_alerts(h, "device_over") == []

        h.node.state.set_active_ips("alice", ["198.51.100.5"])
        await h.minutes(30)
        assert (await only_alert(h, "proxy_protocol_misconfig")).state == "firing"
        await h.minutes(35)  # more than an hour without a repeat
    assert (await only_alert(h, "proxy_protocol_misconfig")).state == "resolved"
    assert len(h.channel.delivered) == 2  # the firing message and the "resolved" reply


# ---------------------------------------------------------------------------------------------
# Host rules: disk_low, db_wal_large, backup_failed, backup_stale, notify_failed
# ---------------------------------------------------------------------------------------------


async def test_disk_low_fires_below_fifteen_percent_once_across_restarts(
    harness: Harness,
) -> None:
    h = harness
    async with running(h, disk=DiskUsage(total=1000, free=149)):
        await h.minutes(3)
    assert messages(h, "Мало места на диске") == 1
    alert = await only_alert(h, "disk_low")
    assert (alert.state, alert.severity, alert.subject_key) == ("firing", "warning", "host")

    for _ in range(2):  # a restarted worker has no memory of what it judged
        async with running(h, disk=DiskUsage(total=1000, free=149)):
            await h.minutes(3)
    assert messages(h, "Мало места на диске") == 1
    assert len(await rule_alerts(h, "disk_low")) == 1

    async with running(h, disk=DiskUsage(total=1000, free=900)):
        await h.minutes(4)
    assert (await only_alert(h, "disk_low")).state == "resolved"
    assert len(h.channel.delivered) == 2


async def test_exactly_fifteen_percent_free_is_fine(harness: Harness) -> None:
    h = harness
    async with running(h, disk=DiskUsage(total=1000, free=150)):
        await h.minutes(4)
    assert await rule_alerts(h, "disk_low") == []
    assert h.channel.delivered == []


async def test_db_wal_large_fires_above_256_mib(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = harness
    size = {"bytes": 256 * 1024 * 1024}
    monkeypatch.setattr(hostinfo, "_wal_size", lambda _path: size["bytes"])
    async with running(h):
        await h.minutes(4)
        assert await rule_alerts(h, "db_wal_large") == []  # exactly 256 MiB: not above
        size["bytes"] += 1
        await h.minutes(3)
        assert messages(h, "WAL") == 1
        alert = await only_alert(h, "db_wal_large")
        assert (alert.state, alert.severity) == ("firing", "warning")
        size["bytes"] = 1024
        await h.minutes(4)
    assert (await only_alert(h, "db_wal_large")).state == "resolved"
    assert len(h.channel.delivered) == 2


async def add_backup(h: Harness, *, status: str, finished_ago: int) -> None:
    finished = h.clock.now() - finished_ago
    async with write_tx(h.sm) as session:
        session.add(
            Backup(
                kind="hourly",
                started_at=finished - 5,
                finished_at=finished,
                status=status,
                error="boom" if status == "failed" else None,
            )
        )


async def test_backup_failed_fires_on_a_failed_backup_and_clears_with_the_next_good_one(
    harness: Harness,
) -> None:
    h = harness
    await add_backup(h, status="failed", finished_ago=60)
    async with running(h):
        await h.minutes(2)
        assert messages(h, "Резервное копирование завершилось ошибкой") == 1
        alert = await only_alert(h, "backup_failed")
        assert (alert.state, alert.severity) == ("firing", "warning")
        assert "boom" not in h.channel.delivered[0].body  # the error text is never copied
        await add_backup(h, status="ok", finished_ago=0)
        await h.minutes(3)
    assert (await only_alert(h, "backup_failed")).state == "resolved"


async def test_backup_stale_is_critical_when_nothing_was_uploaded_for_three_hours(
    harness: Harness,
) -> None:
    h = harness
    async with write_tx(h.sm) as session:
        await write_setting(session, hostinfo.UPLOAD_ENABLED_KEY, True, now=h.clock.now())
    await add_backup(h, status="ok", finished_ago=3 * 3600 + 60)
    async with running(h):
        await h.minutes(3)
        assert messages(h, "ни разу не загружались") == 1
        alert = await only_alert(h, "backup_stale")
        assert (alert.state, alert.severity) == ("firing", "critical")
        uploads = h.settings.paths.upload_dir
        uploads.mkdir(parents=True, exist_ok=True)
        (uploads / "last.json").write_text(
            f'{{"ok": true, "last_upload_at": {h.clock.now()}}}', encoding="utf-8"
        )
        await h.minutes(3)
    assert (await only_alert(h, "backup_stale")).state == "resolved"


async def test_backup_stale_is_silent_when_uploads_are_switched_off(harness: Harness) -> None:
    h = harness
    async with write_tx(h.sm) as session:
        await write_setting(session, hostinfo.UPLOAD_ENABLED_KEY, False, now=h.clock.now())
    await add_backup(h, status="ok", finished_ago=10 * 3600)
    async with running(h):
        await h.minutes(4)
    assert await rule_alerts(h, "backup_stale") == []


async def test_notify_failed_counts_notifications_that_used_up_their_attempts(
    harness: Harness,
) -> None:
    h = harness
    now = h.clock.now()
    async with write_tx(h.sm) as session:
        session.add(
            Notification(
                channel="email_user",
                recipient="user@example.com",
                template_key="user.reminder",
                context_json="{}",
                body="reminder",
                dedup_key="review:failed:1",
                status="failed",
                attempts=6,
                not_before=now,
                created_at=now - 100,
                claimed_at=now - 50,
            )
        )
    async with running(h):
        await h.minutes(3)
        assert messages(h, "Не удалось доставить уведомления") == 1
        alert = await only_alert(h, "notify_failed")
        assert (alert.state, alert.severity) == ("firing", "warning")
    keys = [k for k in (await _note_keys(h)) if k.startswith("alert:")]
    assert len(keys) == 1


async def _note_keys(h: Harness) -> list[str]:
    async with h.sm() as session:
        rows = await session.scalars(select(Notification.dedup_key).order_by(Notification.id))
        return list(rows.all())
