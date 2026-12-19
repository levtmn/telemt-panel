"""Runtime building blocks: backoff, sleeping, sd_notify, the lock, bookkeeping, the tick hook."""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy.exc import OperationalError

from mtpanel.worker import runtime
from mtpanel.worker.runtime import (
    LOOP_FAST,
    Backoff,
    LoopMonitor,
    SdNotifier,
    TickHook,
    WorkerAlreadyRunning,
    WorkerLock,
    describe_error,
    real_sleep,
    summarize_report,
    watchdog_interval_s,
)
from mtpanel.worker.state import WorkerState
from tests.unit.test_worker_runtime_support import (
    FAKE_SECRET,
    FAKE_TOKEN,
    T0,
    fill_datagram_queue,
    make_clock,
    notify_socket,
    settle,
)

# ---------------------------------------------------------------------------------------------
# Backoff and sleeping
# ---------------------------------------------------------------------------------------------


def test_backoff_doubles_up_to_the_cap_and_resets() -> None:
    backoff = Backoff(1.0, 60.0)
    assert [backoff.next() for _ in range(9)] == [1, 2, 4, 8, 16, 32, 60, 60, 60]
    backoff.reset()
    assert backoff.next() == 1


@pytest.mark.parametrize(
    ("initial", "cap", "factor"), [(0, 10, 2), (-1, 10, 2), (5, 4, 2), (1, 10, 0.5)]
)
def test_backoff_rejects_nonsense(initial: float, cap: float, factor: float) -> None:
    with pytest.raises(ValueError, match="backoff"):
        Backoff(initial, cap, factor)


def test_backoff_with_cap_equal_to_initial_is_constant() -> None:
    backoff = Backoff(3, 3)
    assert [backoff.next() for _ in range(3)] == [3, 3, 3]


async def test_real_sleep_returns_at_once_when_already_stopped() -> None:
    stop = asyncio.Event()
    stop.set()
    await asyncio.wait_for(real_sleep(3600, stop), timeout=1)


async def test_real_sleep_ends_when_stop_is_set_and_after_the_timeout() -> None:
    stop = asyncio.Event()
    task = asyncio.create_task(real_sleep(3600, stop))
    await settle()
    assert not task.done()
    stop.set()
    await asyncio.wait_for(task, timeout=1)
    await asyncio.wait_for(real_sleep(0.01, asyncio.Event()), timeout=1)
    await asyncio.wait_for(real_sleep(-5, asyncio.Event()), timeout=1)


# ---------------------------------------------------------------------------------------------
# sd_notify
# ---------------------------------------------------------------------------------------------


def test_sd_notifier_without_an_address_is_a_noop() -> None:
    sd = SdNotifier(None)
    assert not sd.enabled
    assert sd.ready() is False
    assert SdNotifier.from_env({}).enabled is False


def test_sd_notifier_writes_datagrams(tmp_path: Path) -> None:
    path = tmp_path / "notify.sock"
    with notify_socket(path) as sock:
        sd = SdNotifier.from_env({"NOTIFY_SOCKET": str(path)})
        assert sd.enabled
        assert sd.ready()
        assert sd.watchdog()
        assert sd.stopping()
        assert sd.status("all fine")
        assert sock.drain() == ["READY=1", "WATCHDOG=1", "STOPPING=1", "STATUS=all fine"]


def test_sd_notifier_supports_abstract_sockets() -> None:
    name = f"mtpanel-test-{os.getpid()}"
    receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    receiver.bind("\0" + name)
    receiver.settimeout(1)
    try:
        assert SdNotifier("@" + name).watchdog() is True
        assert receiver.recv(100) == b"WATCHDOG=1"
    finally:
        receiver.close()


def test_sd_notifier_swallows_errors(tmp_path: Path) -> None:
    sd = SdNotifier(str(tmp_path / "nobody-listens.sock"))
    assert sd.ready() is False
    assert sd.ready() is False  # the second failure is silent as well


def test_status_is_one_redacted_bounded_line(tmp_path: Path) -> None:
    path = tmp_path / "n.sock"
    with notify_socket(path) as sock:
        sd = SdNotifier(str(path))
        sd.status(f"line one\nline two {FAKE_TOKEN} {FAKE_SECRET}")
        sd.status("x" * 1000)
        first, second = sock.drain()
    assert "\n" not in first
    assert FAKE_TOKEN not in first
    assert FAKE_SECRET not in first
    assert first.startswith("STATUS=line one line two")
    assert len(second) <= len("STATUS=") + 200


def test_a_full_queue_never_blocks_the_sender(tmp_path: Path) -> None:
    with notify_socket(tmp_path / "n.sock") as sock:
        sd = SdNotifier(str(tmp_path / "n.sock"))
        assert sd.watchdog() is True  # an empty queue accepts it
        queued = fill_datagram_queue(tmp_path / "n.sock")  # sized from the kernel's real limit
        assert queued >= 1
        started = time.monotonic()
        results = [sd.watchdog() for _ in range(200)]
        assert time.monotonic() - started < 2
        assert results == [False] * 200  # dropped, without waiting
        assert sock.drain()
        assert sd.watchdog() is True  # and it works again once the queue is drained


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({}, 20.0),
        ({"WATCHDOG_USEC": "60000000"}, 30.0),
        ({"WATCHDOG_USEC": "1000000"}, 1.0),
        ({"WATCHDOG_USEC": "100"}, 1.0),
        ({"WATCHDOG_USEC": "0"}, 20.0),
        ({"WATCHDOG_USEC": "junk"}, 20.0),
        ({"WATCHDOG_USEC": ""}, 20.0),
    ],
)
def test_watchdog_interval_is_half_of_watchdog_usec(env: dict[str, str], expected: float) -> None:
    assert watchdog_interval_s(env) == expected


# ---------------------------------------------------------------------------------------------
# The lock
# ---------------------------------------------------------------------------------------------


def test_only_one_process_can_hold_the_lock(tmp_path: Path) -> None:
    path = tmp_path / "worker.lock"
    first, second = WorkerLock(path), WorkerLock(path)
    first.acquire()
    assert path.read_text().strip() == str(os.getpid())
    with pytest.raises(WorkerAlreadyRunning, match="already running"):
        second.acquire()
    first.release()
    second.acquire()  # free again
    second.release()
    second.release()  # idempotent


def test_the_lock_file_is_never_followed_through_a_symlink(tmp_path: Path) -> None:
    target = tmp_path / "victim"
    target.write_text("keep me")
    link = tmp_path / "worker.lock"
    link.symlink_to(target)
    with pytest.raises(OSError, match=r".*"):
        WorkerLock(link).acquire()
    assert target.read_text() == "keep me"


# ---------------------------------------------------------------------------------------------
# Bookkeeping helpers
# ---------------------------------------------------------------------------------------------


def test_describe_error_is_one_scrubbed_line() -> None:
    exc = RuntimeError(f"bad\nthing {FAKE_TOKEN} {FAKE_SECRET}")
    line = describe_error(exc)
    assert line.startswith("RuntimeError: ")
    assert "\n" not in line
    assert FAKE_TOKEN not in line
    assert FAKE_SECRET not in line


def test_monitor_counts_and_keeps_the_last_error(caplog: pytest.LogCaptureFixture) -> None:
    monitor = LoopMonitor()
    caplog.set_level(logging.ERROR)
    monitor.started("a")
    monitor.error("a", ValueError("first"))
    monitor.error("a", KeyError("second"))
    monitor.error("b", OSError("third"))
    monitor.restarted("a")
    assert monitor.stats["a"].errors == 2
    assert monitor.stats["a"].last_error is not None
    assert monitor.stats["a"].last_error.startswith("KeyError")
    assert (monitor.total_errors, monitor.total_restarts) == (3, 1)
    assert "Traceback" not in caplog.text


def test_summarize_report_is_a_whitelist() -> None:
    report = SimpleNamespace(
        t=120,
        polled=(1, 2),
        ok=(1,),
        failed=(2,),
        partial=True,
        restarted=(),
        overages=("x", "y", "z"),
        elapsed_ms=12.3456,
        skipped=None,
        errors={2: "token=00112233445566778899aabbccddeeff"},
        secret="00112233445566778899aabbccddeeff",
    )
    summary = summarize_report(report, runtime._TICK_FIELDS)
    assert summary == {
        "t": 120,
        "polled": [1, 2],
        "ok": [1],
        "failed": [2],
        "partial": True,
        "restarted": [],
        "overages": 3,
        "elapsed_ms": 12.3,
        "skipped": None,
    }
    assert "errors" not in summary


def test_summarize_report_drops_long_strings_and_non_ids() -> None:
    report = SimpleNamespace(skipped="x" * 33, polled=("a", 1, None), ok="not a list")
    summary = summarize_report(report, ("skipped", "polled", "ok", "missing"))
    assert "skipped" not in summary
    assert summary["polled"] == [1]
    assert "ok" in summary
    assert "missing" in summary
    assert summary["missing"] is None
    assert summarize_report(SimpleNamespace(skipped="x" * 32), ("skipped",)) == {
        "skipped": "x" * 32
    }


# ---------------------------------------------------------------------------------------------
# TickHook
# ---------------------------------------------------------------------------------------------


class StubAlerting:
    def __init__(self, error: BaseException | None = None) -> None:
        self.error = error
        self.ticks: list[int] = []

    async def evaluate(self, t: int) -> None:
        self.ticks.append(t)
        if self.error is not None:
            raise self.error


async def test_tick_hook_beats_then_evaluates() -> None:
    state, clock, alerting = WorkerState(), make_clock(), StubAlerting()
    await TickHook(state, clock, alerting)(T0)
    assert alerting.ticks == [T0]
    assert state.heartbeats[LOOP_FAST] == T0


async def test_tick_hook_swallows_and_counts_alerting_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    monitor = LoopMonitor()
    state = WorkerState()
    hook = TickHook(state, make_clock(), StubAlerting(RuntimeError(f"x {FAKE_TOKEN}")), monitor)
    caplog.set_level(logging.ERROR)
    await hook(T0)  # does not raise
    assert monitor.stats["alerting"].errors == 1
    assert state.heartbeats[LOOP_FAST] == T0  # the poller's own heartbeat survives
    assert FAKE_TOKEN not in caplog.text


async def test_tick_hook_treats_a_busy_database_as_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    monitor = LoopMonitor()
    locked = OperationalError("x", {}, Exception("database is locked"))
    hook = TickHook(WorkerState(), make_clock(), StubAlerting(locked), monitor)
    caplog.set_level(logging.WARNING)
    await hook(T0)
    assert monitor.total_errors == 0
    assert "database busy" in caplog.text


async def test_tick_hook_lets_cancellation_through() -> None:
    hook = TickHook(WorkerState(), make_clock(), StubAlerting(asyncio.CancelledError()))
    with pytest.raises(asyncio.CancelledError):
        await hook(T0)
