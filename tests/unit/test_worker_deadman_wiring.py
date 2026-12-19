"""The dead-man loop inside the worker: registration, heartbeat, allowance table, one real cycle."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Setting
from mtpanel.worker import deadman
from mtpanel.worker.deadman import DEADMAN_URL_KEY, LOOP_DEADMAN
from mtpanel.worker.runtime import ALLOWANCES_S, CRITICAL_LOOPS, LoopSpec, Worker
from tests.unit.test_worker_runtime_rig import Rig, build

#: A public IP literal: the loop then needs no DNS and the test no network.
URL = "https://8.8.8.8/6f1f1c2e-aaaa-bbbb-cccc-0123456789ab"


@pytest.fixture
def rig(sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path) -> Rig:
    return build(sessionmaker, engine, tmp_path)


def spec_of(worker: Worker) -> LoopSpec:
    specs = [s for s in worker.loop_specs() if s.name == LOOP_DEADMAN]
    assert len(specs) == 1
    return specs[0]


async def store(sm: async_sessionmaker[AsyncSession], url: str = URL) -> None:
    async with write_tx(sm) as session:
        session.add(
            Setting(
                key=DEADMAN_URL_KEY,
                value_json=json.dumps(url),
                value_enc=None,
                updated_at=1,
                updated_by="test",
            )
        )


@pytest.fixture
def requests_seen(monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    """Route the loop's real default client to a recording mock transport."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    real = httpx.AsyncClient

    def build_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        return real(*args, transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(deadman.httpx, "AsyncClient", build_client)
    return seen


async def run_one_cycle(rig: Rig) -> None:
    """Run the registered loop until its first sleep, then stop it."""
    stop = asyncio.Event()

    async def one_shot(seconds: float, event: asyncio.Event) -> None:
        sleeps.append(seconds)
        event.set()

    sleeps: list[float] = []
    rig.worker._sleep = one_shot
    await spec_of(rig.worker).run(stop)
    assert sleeps == [300]  # the period of design 9.5: every five minutes


def test_the_deadman_loop_is_registered_once(rig: Rig) -> None:
    names = [s.name for s in rig.worker.loop_specs()]
    assert names.count("deadman") == 1
    assert LOOP_DEADMAN == "deadman"


def test_it_is_not_critical_and_has_no_allowance(rig: Rig) -> None:
    spec = spec_of(rig.worker)
    assert spec.critical is False
    # a slow external service must never make the watchdog restart the worker
    assert spec.allowance_s is None
    assert "deadman" not in ALLOWANCES_S


def test_extra_loops_still_come_last(
    sessionmaker: async_sessionmaker[AsyncSession], engine: AsyncEngine, tmp_path: Path
) -> None:
    async def noop(_stop: asyncio.Event) -> None:
        return None

    extra = build(sessionmaker, engine, tmp_path, extra_loops=(LoopSpec("extra", noop),))
    names = [s.name for s in extra.worker.loop_specs()]
    assert names[-1] == "extra"
    assert names[-2] == "deadman"


def test_the_workers_own_watchdog_does_not_judge_it(rig: Rig) -> None:
    rig.worker._specs = rig.worker.loop_specs()
    judged = {s.name for s in rig.worker._specs if s.allowance_s is not None}
    assert "deadman" not in judged
    # even a silent deadman loop leaves the worker healthy
    for name in judged:
        rig.state.beat(name, rig.clock.now())
    assert rig.worker.stale_loops() == []


async def test_a_cycle_without_a_url_beats_and_sends_nothing(
    rig: Rig, requests_seen: list[httpx.Request]
) -> None:
    await run_one_cycle(rig)
    assert requests_seen == []
    assert rig.state.heartbeats["deadman"] == rig.clock.now()


async def test_a_healthy_worker_pings_the_url(rig: Rig, requests_seen: list[httpx.Request]) -> None:
    await store(rig.sm)
    for name in CRITICAL_LOOPS:
        rig.state.beat(name, rig.clock.now())
    await run_one_cycle(rig)
    assert [str(r.url) for r in requests_seen] == [URL]
    assert rig.state.heartbeats["deadman"] == rig.clock.now()


async def test_a_stale_critical_loop_sends_fail(
    rig: Rig, requests_seen: list[httpx.Request]
) -> None:
    await store(rig.sm)
    for name in CRITICAL_LOOPS:
        rig.state.beat(name, rig.clock.now())
    rig.state.beat("notify.sender", rig.clock.now() - ALLOWANCES_S["notify.sender"] - 1)
    await run_one_cycle(rig)
    assert [str(r.url) for r in requests_seen] == [f"{URL}/fail"]
    assert rig.state.heartbeats["deadman"] == rig.clock.now()  # the ping itself worked


async def test_only_the_critical_loops_are_judged_by_the_ping(
    rig: Rig, requests_seen: list[httpx.Request]
) -> None:
    # the worker's other loops have allowances too, but a slow hostinfo must not read as "dead"
    await store(rig.sm)
    for name in CRITICAL_LOOPS:
        rig.state.beat(name, rig.clock.now())
    for name in ("hostinfo", "daily", "heartbeat"):
        rig.state.beat(name, rig.clock.now() - 100_000)
    await run_one_cycle(rig)
    assert [str(r.url) for r in requests_seen] == [URL]


async def test_the_loop_uses_the_workers_allowance_table(
    sessionmaker: async_sessionmaker[AsyncSession],
    engine: AsyncEngine,
    tmp_path: Path,
    requests_seen: list[httpx.Request],
) -> None:
    rig = build(sessionmaker, engine, tmp_path)
    rig.worker._allowances["poller.fast"] = 10  # a custom table, as Worker(allowances_s=...)
    await store(rig.sm)
    for name in CRITICAL_LOOPS:
        rig.state.beat(name, rig.clock.now())
    rig.state.beat("poller.fast", rig.clock.now() - 10)
    await run_one_cycle(rig)
    rig.state.beat("poller.fast", rig.clock.now() - 11)
    await run_one_cycle(rig)
    assert [str(r.url) for r in requests_seen] == [URL, f"{URL}/fail"]


async def test_a_failing_service_does_not_stop_the_loop_or_the_beat(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("unreachable")

    real = httpx.AsyncClient
    monkeypatch.setattr(
        deadman.httpx,
        "AsyncClient",
        lambda *a, **k: real(*a, transport=httpx.MockTransport(boom), **k),
    )
    await store(rig.sm)
    await run_one_cycle(rig)
    assert rig.state.heartbeats["deadman"] == rig.clock.now()


async def test_the_whole_worker_runs_the_loop_under_supervision(
    rig: Rig, requests_seen: list[httpx.Request]
) -> None:
    from tests.unit.test_worker_runtime_rig import LOOP_COUNT, start, stop

    await store(rig.sm)
    task = await start(rig, expected=LOOP_COUNT)
    await rig.sim.advance(5)
    assert "deadman" in rig.state.heartbeats
    assert len(requests_seen) >= 1
    assert all(str(r.url) in (URL, f"{URL}/fail") for r in requests_seen)
    assert await stop(rig, task) == 0
