"""Helpers shared by the ``test_worker_*`` modules of the worker runtime package.

It only holds factories and fakes (a recording channel, row builders, a recording ``NOTIFY_SOCKET``,
a virtual-time driver for the loops) plus a few tests of the helpers themselves.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import math
import socket
import time
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import ChannelError, OutgoingMessage
from mtpanel.db.engine import in_write_tx, write_tx
from mtpanel.db.models import Alert, EntryPoint, Node, Notification, User
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.timeutil import MSK, FakeClock

#: 2026-10-07 09:00 Moscow time: the "now" of the worker tests.
T0 = int(datetime(2026, 10, 7, 9, 0, tzinfo=MSK).timestamp())

FAKE_TOKEN = "123456789:AAFakeTokenForTests_0123456789abcde"
FAKE_SMTP_PASSWORD = "hunter2-fake-smtp-password"
FAKE_API_AUTH = "fake-auth-header-value-0123456789"
FAKE_SECRET = "00112233445566778899aabbccddeeff"

ADMIN_CHAT = "123456789"
ADMIN = AdminRecipients(telegram_chat_id=ADMIN_CHAT, emails=("admin@example.com",))


def admin_recipients() -> AdminRecipients:
    return ADMIN


def make_clock(start: int = T0) -> FakeClock:
    return FakeClock(start)


class RecordingChannel:
    """A channel that records what it was asked to send and can be scripted to fail."""

    def __init__(self) -> None:
        self.sent: list[OutgoingMessage] = []
        self.fail_with: ChannelError | None = None
        self.in_write_tx_during_send: list[bool] = []
        self._ids = itertools.count(1)

    async def send(self, message: OutgoingMessage) -> str | None:
        self.in_write_tx_during_send.append(in_write_tx())
        if self.fail_with is not None:
            raise self.fail_with
        self.sent.append(message)
        return str(next(self._ids))

    @property
    def bodies(self) -> list[str]:
        return [m.body for m in self.sent]


_counter = itertools.count(1)


async def add_node(
    sm: async_sessionmaker[AsyncSession],
    *,
    name: str | None = None,
    status: str = "active",
    now: int = T0,
    **fields: Any,
) -> int:
    """Insert a node row (own transaction) and return its id."""
    n = next(_counter)
    values: dict[str, Any] = {
        "name": name or f"node-{n}",
        "status": status,
        "public_ipv4": f"203.0.113.{n % 250 + 1}",
        "awg_ip": f"10.66.0.{n % 250 + 2}",
        "tls_domain": "example.com",
        "created_at": now,
        "updated_at": now,
    }
    values.update(fields)
    async with write_tx(sm) as session:
        node = Node(**values)
        session.add(node)
        await session.flush()
        return node.id


async def add_entry(
    sm: async_sessionmaker[AsyncSession], node_id: int, *, now: int = T0, **fields: Any
) -> int:
    n = next(_counter)
    values: dict[str, Any] = {
        "node_id": node_id,
        "kind": "direct",
        "label": f"entry-{n}",
        "host": f"entry{n}.example.com",
        "port": 443,
        "tls_domain": "example.com",
        "created_at": now,
        "updated_at": now,
    }
    values.update(fields)
    async with write_tx(sm) as session:
        entry = EntryPoint(**values)
        session.add(entry)
        await session.flush()
        return entry.id


async def add_user(
    sm: async_sessionmaker[AsyncSession],
    *,
    username: str | None = None,
    now: int = T0,
    **fields: Any,
) -> int:
    n = next(_counter)
    values: dict[str, Any] = {
        "username": username or f"user{n}",
        "display_name": username or f"User {n}",
        "status": "active",
        "secret": FAKE_SECRET,
        "created_at": now,
        "updated_at": now,
    }
    values.update(fields)
    async with write_tx(sm) as session:
        user = User(**values)
        session.add(user)
        await session.flush()
        return user.id


async def alerts(sm: async_sessionmaker[AsyncSession]) -> list[Alert]:
    async with sm() as session:
        return list((await session.scalars(select(Alert).order_by(Alert.id))).all())


async def notifications(sm: async_sessionmaker[AsyncSession]) -> list[Notification]:
    async with sm() as session:
        return list((await session.scalars(select(Notification).order_by(Notification.id))).all())


class RecordingNotifySocket:
    """A bound unix datagram socket standing in for ``$NOTIFY_SOCKET``."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._sock.bind(str(path))
        self._sock.setblocking(False)

    def drain(self) -> list[str]:
        """Every datagram received since the last call."""
        out: list[str] = []
        while True:
            try:
                out.append(self._sock.recv(4096).decode("utf-8"))
            except BlockingIOError:
                return out

    def close(self) -> None:
        self._sock.close()


def datagram_queue_limit() -> int:
    """The kernel's queue length for unix datagram sockets (differs between hosts: 512 on many
    desktops, 10 or 1024 elsewhere). The tests derive their flood size from it."""
    try:
        return int(Path("/proc/sys/net/unix/max_dgram_qlen").read_text())
    except (OSError, ValueError):
        return 10


def fill_datagram_queue(path: Path | str) -> int:
    """Fill the receiver's queue from FRESH senders (a single sender is also limited by its own
    send buffer, which stops it well before the receiver is full). Returns the datagrams queued.

    Raises AssertionError if the queue never fills, so a test cannot pass on a missed flood.
    """
    cap = datagram_queue_limit() * 2 + 100
    for queued in range(cap):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as flood:
            flood.setblocking(False)
            try:
                flood.sendto(b"x", str(path))
            except BlockingIOError:
                return queued
    raise AssertionError(f"the receiver queue did not fill after {cap} datagrams")


@contextlib.contextmanager
def notify_socket(path: Path) -> Iterator[RecordingNotifySocket]:
    sock = RecordingNotifySocket(path)
    try:
        yield sock
    finally:
        sock.close()


class _Waiter:
    __slots__ = ("due", "future", "seq")

    def __init__(self, due: int, seq: int, future: asyncio.Future[None]) -> None:
        self.due = due
        self.seq = seq
        self.future = future


class SimTime:
    """Deterministic virtual time for the worker's loops.

    ``sleep(seconds, stop)`` is the worker's injectable :data:`~mtpanel.worker.runtime.Sleeper`
    (``wait(stop, seconds)`` is the pollers' ``StopWaiter``). Nothing really sleeps: a sleeper
    registers a waiter that is due ``ceil(seconds)`` fake seconds after the fake clock's "now" (at
    least one), and :meth:`advance` moves the clock from due time to due time, waking one waiter
    at a time and letting the woken loop run until it sleeps again. A sleeper also returns at
    once when its stop event is set. The result is repeatable: waiters due at the same second wake
    in registration order.
    """

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self._waiters: list[_Waiter] = []
        self._seq = itertools.count()
        self.durations: list[float] = []
        self.registrations = 0

    @property
    def sleeping(self) -> int:
        return len(self._waiters)

    async def sleep(self, seconds: float, stop: asyncio.Event) -> None:
        if stop.is_set():
            return
        self.durations.append(seconds)
        due = self.clock.now() + (max(1, math.ceil(seconds)) if seconds > 0 else 0)
        waiter = _Waiter(due, next(self._seq), asyncio.get_running_loop().create_future())
        self._waiters.append(waiter)
        self.registrations += 1
        stopper = asyncio.ensure_future(stop.wait())
        try:
            await asyncio.wait({waiter.future, stopper}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            stopper.cancel()
            if waiter in self._waiters:
                self._waiters.remove(waiter)

    async def wait(self, stop: asyncio.Event, timeout: float) -> bool:  # noqa: ASYNC109
        """The pollers' ``StopWaiter``: True when ``stop`` was set."""
        await self.sleep(timeout, stop)
        return stop.is_set()

    async def until_sleeping(self, count: int, *, timeout_s: float = 10.0) -> None:
        """Wait (really, briefly) until at least ``count`` sleepers are registered."""
        deadline = time.monotonic() + timeout_s
        while len(self._waiters) < count:
            if time.monotonic() > deadline:
                raise AssertionError(f"only {len(self._waiters)} of {count} loops are sleeping")
            await asyncio.sleep(0.001)

    async def _fire(self, waiter: _Waiter, *, expect_rearm: bool) -> None:
        before = len(self._waiters)
        self._waiters.remove(waiter)
        waiter.future.set_result(None)
        if not expect_rearm:
            await asyncio.sleep(0)
            return
        deadline = time.monotonic() + 10.0
        while len(self._waiters) < before:
            if time.monotonic() > deadline:
                raise AssertionError("a woken loop did not go back to sleep")
            await asyncio.sleep(0.0005)

    async def advance(self, seconds: int, *, expect_rearm: bool = True) -> None:
        """Move the clock forward, waking every sleeper that falls due on the way."""
        target = self.clock.now() + seconds
        while True:
            due = [w for w in self._waiters if w.due <= target]
            if not due:
                break
            waiter = min(due, key=lambda w: (w.due, w.seq))
            if waiter.due > self.clock.now():
                self.clock.set(waiter.due)
            await self._fire(waiter, expect_rearm=expect_rearm)
        self.clock.set(target)


async def settle(times: int = 20) -> None:
    """Let ready tasks run (a few event-loop turns)."""
    for _ in range(times):
        await asyncio.sleep(0)


def test_make_clock_starts_at_t0() -> None:
    assert make_clock().now() == T0


async def test_recording_channel_records_and_fails() -> None:
    channel = RecordingChannel()
    message = OutgoingMessage(recipient="1", body="b")
    assert await channel.send(message) == "1"
    channel.fail_with = ChannelError("transient", "down")
    with pytest.raises(ChannelError):
        await channel.send(message)
    assert channel.bodies == ["b"]


async def test_simtime_wakes_in_due_order_and_moves_the_clock() -> None:
    clock = FakeClock(100)
    sim = SimTime(clock)
    stop = asyncio.Event()
    woke: list[tuple[str, int]] = []

    async def loop(name: str, period: int) -> None:
        while not stop.is_set():
            await sim.sleep(period, stop)
            if not stop.is_set():
                woke.append((name, clock.now()))

    tasks = [asyncio.create_task(loop("a", 5)), asyncio.create_task(loop("b", 7))]
    await sim.until_sleeping(2)
    await sim.advance(15)
    assert woke == [("a", 105), ("b", 107), ("a", 110), ("b", 114), ("a", 115)]
    assert clock.now() == 115
    stop.set()
    await asyncio.gather(*tasks)


async def test_simtime_sleeper_returns_at_once_when_stop_is_set() -> None:
    sim = SimTime(FakeClock(0))
    stop = asyncio.Event()
    task = asyncio.create_task(sim.sleep(1000, stop))
    await sim.until_sleeping(1)
    stop.set()
    await task
    assert sim.sleeping == 0
