"""What the provisioning flows need from the worker (built once, shared by every handler).

:class:`FlowDeps` is a plain bundle; ``build_handlers(deps)`` closes the handlers over it. The
worker wires the real objects (see ``docs/operations/node-bootstrap.md``); tests pass fakes and a
``sleep`` that advances a :class:`~mtpanel.timeutil.FakeClock`, so no flow ever waits in real
time there.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import Settings
from mtpanel.crypto import SecretBox
from mtpanel.db.models import Node, SshKey
from mtpanel.domain.node_ops import MAINTENANCE_S
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.pool import SshPool
from mtpanel.telemt.releases import ReleaseFetcher
from mtpanel.timeutil import Clock
from mtpanel.worker.clients import NodeClientPool

__all__ = ["FlowDeps", "SshFactory", "Timing"]

SshFactory = Callable[[Node, SshKey], NodeSsh]
SleepFn = Callable[[float], Awaitable[None]]

#: Longest single sleep of a waiting loop; the job lease is renewed by the runner meanwhile.
MAX_SLEEP_S: Final = 30.0


@dataclass(frozen=True, slots=True)
class Timing:
    """The waits of design 10.4, in seconds (tests shrink them)."""

    poll_interval_s: float = 2.0
    install_health_s: int = 90
    upgrade_health_s: int = 60
    upgrade_ready_s: int = 120
    canary_tick_s: float = 30.0
    maintenance_s: int = MAINTENANCE_S
    restart_health_s: int = 90


@dataclass(slots=True)
class FlowDeps:
    """Collaborators of the flows.

    ``clients`` should be the worker's :class:`NodeClientPool` (the one the pollers use): a key
    rotation is finished by the client that really talked to the node with the new key.
    ``fetcher`` is ``None`` only where no release is ever downloaded. ``on_node_forgotten`` is
    called with the node id after a node was paused or removed (the worker drops the node from
    ``Reconciler.forget_node``, ``WorkerState`` and the pollers). ``ssh_factory`` replaces
    ``NodeSsh.from_rows`` (tests).
    """

    sessionmaker: async_sessionmaker[AsyncSession]
    clock: Clock
    box: SecretBox
    settings: Settings
    pool: SshPool
    clients: NodeClientPool
    fetcher: ReleaseFetcher | None = None
    sleep: SleepFn = asyncio.sleep
    recipients: AdminRecipients | None = None
    ssh_factory: SshFactory | None = None
    on_node_forgotten: Callable[[int], None] | None = None
    timing: Timing = field(default_factory=Timing)
    required_helper_version: str | None = None

    def now(self) -> int:
        return int(self.clock.now())
