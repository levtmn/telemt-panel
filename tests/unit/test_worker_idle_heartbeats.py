"""An installation with zero nodes and zero users: every loop keeps beating inside its allowance.

The real production wiring (``Worker.from_settings``, the real expiry/reminder/alerting/... loops
on a migrated empty database) runs for 30 simulated minutes on a fake clock. The validation on the
dev VM saw ``stale loops: expiry`` on an idle worker; this pins that no loop can go silent longer
than its allowance when there is nothing to do, and records the time to READY.
"""

from __future__ import annotations

import asyncio
import time
from itertools import pairwise
from pathlib import Path

import pytest

from mtpanel.crypto import SecretBox
from mtpanel.worker.runtime import ALLOWANCES_S, SdNotifier, Worker
from tests.unit.test_worker_runtime_support import SimTime, make_clock
from tests.unit.test_worker_runtime_watchdog import settings_for

SIMULATED_S = 30 * 60
#: waits on REAL time (``asyncio.wait_for``), so it cannot be simulated with a fake clock
REAL_TIME_LOOPS = frozenset({"bot.admin"})
#: systemd's TimeoutStartSec in the dev unit (deploy/dev/remote.sh); READY must come well before.
TIMEOUT_START_S = 120


async def test_an_idle_installation_never_lets_a_loop_go_quiet_longer_than_its_allowance(
    migrated_db_path: Path,
) -> None:
    pytest.importorskip("mtpanel.worker.poller")
    clock = make_clock()
    sim = SimTime(clock)
    worker = Worker.from_settings(
        settings_for(migrated_db_path),
        clock=clock,
        secret_box=SecretBox(bytes(range(32))),
        sleeper=sim.sleep,
        poller_wait=sim.wait,
        sd=SdNotifier(None),
        use_lock=False,
        shutdown_grace_s=0.2,
    )
    beats: dict[str, list[int]] = {}  # every distinct heartbeat value seen, per loop
    try:
        started = time.monotonic()
        task = asyncio.create_task(worker.run())
        await sim.until_sleeping(12)
        for _ in range(600):  # real start-up work (DB) runs between the simulated seconds
            await sim.advance(1)
            if worker.is_ready():
                break
            await asyncio.sleep(0.05)
        real_to_ready = time.monotonic() - started
        assert worker.is_ready()
        assert real_to_ready < TIMEOUT_START_S, real_to_ready
        start_at = clock.now()
        for _ in range(SIMULATED_S):
            await sim.advance(1)
            for loop, beat in worker.state.heartbeats.items():
                seen = beats.setdefault(loop, [])
                if not seen or seen[-1] != beat:
                    seen.append(beat)
            stale = [n for n in worker.stale_loops() if n not in REAL_TIME_LOOPS]
            assert stale == [], (clock.now() - start_at, stale)
        worker.stop()
        assert await asyncio.wait_for(task, timeout=10) == 0
    finally:
        await worker._close_resources()
    watched = {
        s.name: s.allowance_s
        for s in worker._specs
        if s.allowance_s is not None and s.name not in REAL_TIME_LOOPS
    }
    assert "expiry" in watched
    for name, allowance in watched.items():
        times = [start_at, *beats.get(name, []), start_at + SIMULATED_S]
        times = sorted(set(times))
        gaps = [b - a for a, b in pairwise(times)]
        assert max(gaps) <= allowance, (name, max(gaps), allowance)
    assert ALLOWANCES_S["expiry"] == watched["expiry"]
