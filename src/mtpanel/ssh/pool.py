"""``SshPool``: one connection per node at a time, a global cap, idle close, clean shutdown.

* Every node id has an ``asyncio.Lock``: operations on one node are serialised for the whole
  ``async with pool.session(...)`` block, so a rollout step never interleaves with a poll-driven
  check on the same node.
* A global semaphore caps the number of nodes worked on in parallel (default 4). The node lock is
  taken first, so a task waiting for its node never holds one of the global slots.
* The total number of OPEN connections (idle ones included) never exceeds the cap: before a new
  connection is opened the least recently used idle connection of another node is closed.
* A connection is reused only while the node's link ``identity`` (address, port, user, key and
  pinned host key digests) is unchanged; a re-pinned host key or a rotated key never rides on an
  old authenticated connection.
* Idle connections close after ``idle_seconds`` (checked lazily with the injectable
  ``monotonic`` clock and by a ``loop.call_later`` timer that is cancelled on shutdown).
* :meth:`aclose` closes every connection (in-flight commands fail with ``Unreachable``), cancels
  the timers and awaits the closing tasks; nothing is left running.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.errors import Unreachable

__all__ = ["SshPool"]

logger = logging.getLogger(__name__)

DEFAULT_MAX_CONNECTIONS = 4
DEFAULT_IDLE_SECONDS = 30.0


@dataclass
class _Entry:
    ssh: NodeSsh
    busy: bool = False
    last_used: float = 0.0
    timer: asyncio.TimerHandle | None = field(default=None, repr=False)


class SshPool:
    def __init__(
        self,
        *,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        idle_seconds: float = DEFAULT_IDLE_SECONDS,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_connections < 1:
            raise ValueError("max_connections must be at least 1")
        if idle_seconds <= 0:
            raise ValueError("idle_seconds must be positive")
        self._max = max_connections
        self._idle = idle_seconds
        self._now = monotonic
        self._sem = asyncio.Semaphore(max_connections)
        self._locks: dict[int, asyncio.Lock] = {}
        self._entries: dict[int, _Entry] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._closed = False

    # ------------------------------------------------------------------------------ inspection
    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def open_connections(self) -> int:
        return sum(1 for e in self._entries.values() if e.ssh.is_connected)

    @property
    def max_connections(self) -> int:
        return self._max

    # ---------------------------------------------------------------------------------- session
    @asynccontextmanager
    async def session(self, node_id: int, factory: Callable[[], NodeSsh]) -> AsyncIterator[NodeSsh]:
        """Yield a connected :class:`NodeSsh` for ``node_id``, exclusive until the block ends.

        ``factory`` builds a fresh (unconnected) client from the node's CURRENT data; it is called
        once the node lock is held, so it sees any re-pin that happened while waiting.
        """
        self._check_open()
        lock = self._locks.setdefault(node_id, asyncio.Lock())
        async with lock:
            self._check_open()
            async with self._sem:
                self._check_open()
                ssh = self._take(node_id, factory)
                entry = self._entries[node_id]
                entry.busy = True
                try:
                    self._make_room(node_id)
                    await ssh.connect()
                    self._check_open()
                    yield ssh
                except BaseException:
                    # Cancelled, failed or aborted by shutdown: the channel state is unknown.
                    self._evict(node_id)
                    raise
                else:
                    self._release(node_id, entry)
                finally:
                    entry.busy = False

    def _check_open(self) -> None:
        if self._closed:
            raise Unreachable("the SSH pool is shut down", retryable=False)

    def _take(self, node_id: int, factory: Callable[[], NodeSsh]) -> NodeSsh:
        candidate = factory()
        entry = self._entries.get(node_id)
        if entry is not None:
            self._cancel_timer(entry)
            fresh = self._now() - entry.last_used < self._idle
            if entry.ssh.is_connected and fresh and entry.ssh.identity == candidate.identity:
                return entry.ssh
            self._spawn_close(entry.ssh)
            del self._entries[node_id]
        self._entries[node_id] = _Entry(candidate, last_used=self._now())
        return candidate

    def _make_room(self, node_id: int) -> None:
        """Keep open connections within the cap, counting the one about to open.

        A busy entry occupies a slot even before its connection is established (several tasks may
        be mid-connect at once), so slots = busy entries + idle connected ones; idle ones of other
        nodes are closed, least recently used first, until the total fits.
        """
        while True:
            occupied = sum(1 for e in self._entries.values() if e.busy or e.ssh.is_connected)
            if occupied <= self._max:
                return
            idle = [
                (e.last_used, nid)
                for nid, e in self._entries.items()
                if nid != node_id and not e.busy and e.ssh.is_connected
            ]
            if not idle:
                return  # cannot happen: busy entries are bounded by the semaphore
            self._evict(min(idle)[1])

    def _release(self, node_id: int, entry: _Entry) -> None:
        if self._entries.get(node_id) is not entry:
            return
        if self._closed or not entry.ssh.is_connected:
            self._evict(node_id)
            return
        entry.last_used = self._now()
        loop = asyncio.get_running_loop()
        entry.timer = loop.call_later(self._idle, self._on_idle_timer, node_id, entry)

    # ---------------------------------------------------------------------------- idle handling
    def _cancel_timer(self, entry: _Entry) -> None:
        if entry.timer is not None:
            entry.timer.cancel()
            entry.timer = None

    def _on_idle_timer(self, node_id: int, entry: _Entry) -> None:
        entry.timer = None
        if self._entries.get(node_id) is entry and not entry.busy:
            self._evict(node_id)

    def reap_idle(self) -> int:
        """Close idle connections older than ``idle_seconds`` (by the injected clock)."""
        now = self._now()
        stale = [
            nid
            for nid, e in self._entries.items()
            if not e.busy and now - e.last_used >= self._idle
        ]
        for nid in stale:
            self._evict(nid)
        return len(stale)

    def _evict(self, node_id: int) -> None:
        entry = self._entries.pop(node_id, None)
        if entry is not None:
            self._cancel_timer(entry)
            self._spawn_close(entry.ssh)

    def _spawn_close(self, ssh: NodeSsh) -> None:
        conn = ssh.close_nowait()
        if conn is None:
            return
        task = asyncio.get_running_loop().create_task(self._finish_close(conn))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    @staticmethod
    async def _finish_close(conn: object) -> None:
        wait_closed = getattr(conn, "wait_closed", None)
        if wait_closed is None:
            return
        with contextlib.suppress(Exception):
            await asyncio.wait_for(wait_closed(), 5)
        abort = getattr(conn, "abort", None)
        if abort is not None:
            with contextlib.suppress(Exception):
                abort()

    # ------------------------------------------------------------------------------- shutdown
    async def aclose(self) -> None:
        """Close everything; idempotent. In-flight commands fail with ``Unreachable``."""
        self._closed = True
        for node_id in list(self._entries):
            self._evict(node_id)
        tasks = list(self._tasks)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()

    async def __aenter__(self) -> SshPool:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()
