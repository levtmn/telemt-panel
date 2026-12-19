"""Fixtures of the end-to-end worker tests.

The tests run the **real** :class:`~mtpanel.worker.runtime.Worker` (real pollers, alerting loop,
sender loop, hostinfo and daily jobs, real SQLite file) against in-process fake telemt nodes, with

* a :class:`~mtpanel.timeutil.FakeClock` shared by the worker and the fake nodes,
* :class:`~tests.unit.test_worker_runtime_support.SimTime` as the only source of waiting (the
  worker's sleeper and the pollers' ``wait``): nothing sleeps, a test moves time with
  ``await h.sim.advance(seconds)``,
* recording fake channels in place of Telegram and SMTP (the worker's ``channels_factory``),
* a transport wrapper that counts requests made while a write transaction is open.

``harness`` builds one node ``alpha`` (``mode='observe'``, ``layout='legacy'``, design 12.2) with
an encrypted API credential, one entry point, an encrypted bot token and an admin chat id.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import Channel, ChannelError, OutgoingMessage
from mtpanel.config import Paths, Settings, Telegram
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import in_write_tx, write_tx
from mtpanel.db.models import EntryPoint, Node, Setting
from mtpanel.domain.nodes import api_auth_context
from mtpanel.timeutil import FakeClock
from mtpanel.worker.hostinfo import DiskUsage
from mtpanel.worker.notify import BOT_TOKEN_KEY, ChannelConfig, secret_context
from mtpanel.worker.runtime import SdNotifier, Worker
from tests.integration.fake_telemt.node import FakeNode
from tests.unit.test_admin_bot_support import FakeApi
from tests.unit.test_worker_runtime_support import FAKE_TOKEN, SimTime


class IdleBotApi(FakeApi):
    """The bot's transport in these tests: a long poll that never returns (no updates, no network).

    The bot serves users too, so with a stored token it polls; an instantly returning fake would
    make the loop spin. ``BotPoller`` abandons the pending call as soon as the worker stops.
    """

    async def get_updates(self, offset: int | None, poll_timeout_s: int) -> list[dict[str, Any]]:
        await asyncio.Event().wait()
        return []  # pragma: no cover


KEY = bytes(range(32))
ADMIN_CHAT_ID = 123456789
LOOP_COUNT = 13  # incl. the reconciler, expiry, reminders and mode-watch


@dataclass(frozen=True, slots=True)
class Delivered:
    """One message a recording channel accepted."""

    at: int
    body: str
    reply_to: str | None
    provider_id: str


class RecordingAdminChannel:
    """Stands in for Telegram: records what is sent, can be switched off to fail."""

    def __init__(self, clock: FakeClock) -> None:
        self._clock = clock
        self.delivered: list[Delivered] = []
        self.down = False
        self.during_write_tx: list[bool] = []

    async def send(self, message: OutgoingMessage) -> str | None:
        self.during_write_tx.append(in_write_tx())
        if self.down:
            raise ChannelError("transient", "telegram is down")
        provider_id = str(100 + len(self.delivered))
        self.delivered.append(
            Delivered(self._clock.now(), message.body, message.reply_to, provider_id)
        )
        return provider_id

    def containing(self, text: str) -> list[Delivered]:
        return [d for d in self.delivered if text in d.body]


class GuardedTransport(httpx.AsyncBaseTransport):
    """Delegates to a fake node's transport and counts requests made inside ``write_tx``."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner
        self.requests = 0
        self.inside_write_tx = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        if in_write_tx():
            self.inside_write_tx += 1
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:  # the fake node owns the real transport
        return None


@dataclass
class Harness:
    settings: Settings
    box: SecretBox
    clock: FakeClock
    sim: SimTime
    node: FakeNode
    node_id: int
    channel: RecordingAdminChannel
    sm: async_sessionmaker[AsyncSession]
    transport: GuardedTransport
    db_path: Path
    ssh_reachable: bool = True
    config_seen: list[ChannelConfig] = field(default_factory=list)
    workers: list[Worker] = field(default_factory=list)

    def channels_factory(self, config: ChannelConfig) -> Mapping[str, Channel]:
        self.config_seen.append(config)
        return {"tg_admin": self.channel, "email_admin": self.channel}

    async def _ssh_probe(self, _host: str, _port: int) -> bool:
        return self.ssh_reachable

    def new_worker(self) -> Worker:
        worker = Worker.from_settings(
            self.settings,
            clock=self.clock,
            transport_factory=lambda _base_url: self.transport,
            channels_factory=self.channels_factory,
            secret_box=self.box,
            sleeper=self.sim.sleep,
            poller_wait=self.sim.wait,
            ssh_probe=self._ssh_probe,
            sd=SdNotifier(None),
            use_lock=False,
            shutdown_grace_s=0.5,
            disk_usage=lambda _path: DiskUsage(total=1000, free=900),
            bot_api_factory=lambda _token: IdleBotApi(),  # the bot never reaches a real Telegram
        )
        self.workers.append(worker)
        return worker

    @asynccontextmanager
    async def running(self) -> AsyncIterator[Worker]:
        """A worker that is up (first tick and first full round done) for the ``with`` block."""
        worker = self.new_worker()
        task = asyncio.create_task(worker.run())
        try:
            await self.sim.until_sleeping(LOOP_COUNT)
            yield worker
        finally:
            worker.stop()
            await asyncio.wait_for(task, timeout=15)

    async def minutes(self, count: int) -> None:
        await self.sim.advance(60 * count)


@pytest.fixture
def clock(fake_clock: FakeClock) -> FakeClock:
    return fake_clock


@pytest_asyncio.fixture
async def harness(
    migrated_db_path: Path,
    sessionmaker: async_sessionmaker[AsyncSession],
    fake_clock: FakeClock,
    fake_node: Callable[..., FakeNode],
) -> Harness:
    box = SecretBox(KEY)
    node = fake_node("alpha", tls_domain="tls.example.com")
    async with write_tx(sessionmaker) as session:
        row = Node(
            name="alpha",
            status="active",
            mode="observe",
            layout="legacy",
            public_ipv4="203.0.113.10",
            awg_ip="10.66.0.11",
            api_port=9091,
            tls_domain="tls.example.com",
            created_at=fake_clock.now(),
            updated_at=fake_clock.now(),
        )
        session.add(row)
        await session.flush()
        assert node.auth_header is not None
        row.api_auth_enc = box.seal(node.auth_header, api_auth_context(row.id))
        session.add(
            EntryPoint(
                node_id=row.id,
                kind="direct",
                label="main",
                host="203.0.113.10",
                port=443,
                tls_domain="tls.example.com",
                created_at=fake_clock.now(),
                updated_at=fake_clock.now(),
            )
        )
        session.add(
            Setting(
                key=BOT_TOKEN_KEY,
                value_json=None,
                value_enc=box.seal(FAKE_TOKEN, secret_context(BOT_TOKEN_KEY)),
                updated_at=fake_clock.now(),
                updated_by="test",
            )
        )
        node_id = row.id
    settings = Settings(
        env="dev",
        paths=Paths(
            state_dir=migrated_db_path.parent,
            run_dir=migrated_db_path.parent,
            upload_dir=migrated_db_path.parent / "upload",
        ),
        telegram=Telegram(admin_chat_id=ADMIN_CHAT_ID),
    )
    return Harness(
        settings=settings,
        box=box,
        clock=fake_clock,
        sim=SimTime(fake_clock),
        node=node,
        node_id=node_id,
        channel=RecordingAdminChannel(fake_clock),
        sm=sessionmaker,
        transport=GuardedTransport(node.transport),
        db_path=migrated_db_path,
    )
