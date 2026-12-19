"""The end-to-end harness of the provisioning flows.

It links the two fakes that already exist: the in-process asyncssh node with the Python fake of
the ``mtpanel-node`` helper (``tests/integration/ssh``) and the high-fidelity fake telemt
(``tests/integration/fake_telemt``). A :class:`LinkedHelper` makes ``activate`` / ``start`` /
``restart`` / ``stop`` / ``put-access`` / ``put-config`` act on the fake telemt like the real units
would: a started telemt serves the users of the last ``access.toml``, reports the activated
version, and answers to the ``auth_header`` of the last ``telemt.toml``. A version in
``helper.broken`` never comes up healthy.

``FlowsEnv`` builds a panel database with plans and users, any number of nodes (each with its own
ssh server on its own loopback address and its own fake telemt), a fake GitHub for the release
downloads, the :class:`FlowDeps` and a :class:`JobRunner`. Time is a ``FakeClock``; the flows'
``sleep`` advances it, so a 90 s health wait costs nothing.

Fake secrets are obviously fake values (``FAKE_*``) so a test can assert that none of them
appears in a job log, an audit row, a page or an exception.
"""

from __future__ import annotations

import math
import re
import tomllib
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import asyncssh
import pytest_asyncio
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import Settings
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Job, Node, NodeUserState, User
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import entry_points, node_ops, plans, users
from mtpanel.domain import nodes as nodes_domain
from mtpanel.provision_flows import FlowDeps, Timing, build_handlers
from mtpanel.ssh.keys import ssh_key_context
from mtpanel.ssh.pool import SshPool
from mtpanel.telemt.releases import ReleaseFetcher, ReleaseLock, asset_name
from mtpanel.timeutil import FakeClock, today_msk
from mtpanel.worker.clients import NodeClientPool
from mtpanel.worker.jobs_runner import JobRunner
from tests.integration.fake_telemt.failures import FailurePlan
from tests.integration.fake_telemt.node import TEST_TIMEOUTS, FakeNode
from tests.integration.fake_telemt.state import FakeTelemtState
from tests.integration.ssh.support import (
    FakeHelper,
    FakeNodeServer,
    _AuthServer,
    _Refuse,
)
from tests.unit.test_releases_support import FakeGithub, good_tar, sha

FAKE_API_AUTH = "fake-api-auth-secret-0001"
FAKE_API_AUTH_2 = "fake-api-auth-secret-0002"
SECRETS = {
    "alice": "00112233445566778899aabbccddeeff",
    "bob": "ffeeddccbbaa99887766554433221100",
    "carol": "0123456789abcdef0123456789abcdef",
}
PROBE_SECRET = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
TLS_DOMAIN = "a.example.com"
HUB_IP = "127.0.0.250"
PROBE_IP = "127.0.0.251"
OLD_VERSION = "3.5.11"
NEW_VERSION = "3.6.0"


class VersionedState(FakeTelemtState):
    """The fake telemt that reports the version of the binary the helper activated."""

    version: str = OLD_VERSION

    def system_info(self) -> dict[str, Any]:
        data = super().system_info()
        data["version"] = self.version
        return data


class LinkedHelper(FakeHelper):
    """The fake helper wired to a fake telemt (see the module docstring)."""

    def __init__(self, telemt: FakeNode) -> None:
        super().__init__()
        self.telemt = telemt
        self.helper_version = "1.0.0"
        self.layout: str | None = None
        self.legacy_config: str | None = None
        self.firewall: dict[str, Any] = {"ufw": {"installed": False, "active": False, "rules": []}}
        self.arch = "x86_64"
        self.broken: set[str] = set()
        self.fail_once: dict[str, int] = {}
        self.events: list[str] = []
        self.access_text = ""
        self._down: Any = None
        self._halt()

    # -- the telemt side -------------------------------------------------------------------------

    def _halt(self) -> None:
        if self._down is None:
            self._down = self.telemt.failures.down()
        self.events.append("halt")

    def _auth_header(self) -> str | None:
        if self.config is None:
            return None
        match = re.search(r'^auth_header = "(.*)"$', self.config.decode("utf-8"), re.MULTILINE)
        return match.group(1) if match else None

    def _load_access(self) -> None:
        state = self.telemt.state
        for name in list(state.usernames):
            state.remove_user(name)
        if not self.access_text:
            return
        table = tomllib.loads(self.access_text).get("access", {})
        enabled = table.get("user_enabled", {})
        expirations = table.get("user_expirations", {})
        bulk: dict[str, dict[str, Any]] = {}
        for name, secret in table.get("users", {}).items():
            fields: dict[str, Any] = {"secret": secret, "enabled": enabled.get(name, True)}
            if name in expirations:
                fields["expiration_rfc3339"] = expirations[name]
            if name in table.get("user_max_tcp_conns", {}):
                fields["max_tcp_conns"] = table["user_max_tcp_conns"][name]
            if name in table.get("user_max_unique_ips", {}):
                fields["max_unique_ips"] = table["user_max_unique_ips"][name]
            bulk[name] = fields
        state.bulk_load(bulk)

    def _boot(self) -> None:
        version = self.current or OLD_VERSION
        if self._down is not None:
            self._down.remove()
            self._down = None
        self.events.append(f"boot:{version}")
        if version in self.broken:
            self._down = self.telemt.failures.down()
            return
        state = self.telemt.state
        assert isinstance(state, VersionedState)
        state.version = version
        state.restart_process()
        self._load_access()
        state.set_auth_header(self._auth_header())

    # -- verbs -----------------------------------------------------------------------------------

    def run(self, verb: str, args: dict[str, Any], stdin: bytes) -> str:
        if verb in self.fail_once:
            raise _Refuse(self.fail_once.pop(verb), "injected failure")
        if verb == "read-config" and self.legacy_config is not None:
            return self.legacy_config
        out = super().run(verb, args, stdin)
        if verb == "put-access":
            self.access_text = stdin.decode("utf-8")
        elif verb in ("start", "restart", "activate", "rollback-config"):
            if verb != "rollback-config" or self.state == "active":
                self._boot()
        elif verb == "stop":
            self._halt()
        return out

    def _facts(self) -> dict[str, Any]:
        data = super()._facts()
        data["helper_version"] = self.helper_version
        data["arch"] = self.arch
        data["firewall"] = self.firewall
        data["disk_free_bytes"] = {"opt": 10**10, "etc": 10**10, "var_lib": 10**10}
        data["telemt_unit"]["active_state"] = self.state
        if self.layout is not None:
            data["telemt"]["layout"] = self.layout
        return data


@dataclass
class NodeHandle:
    """One node of the harness: its row id and its two fakes."""

    name: str
    id: int
    awg_ip: str
    server: FakeNodeServer
    helper: LinkedHelper
    telemt: FakeNode
    api_auth: str

    @property
    def commands(self) -> list[str]:
        return self.server.command_lines

    def verbs(self) -> list[str]:
        """The helper verbs received so far, in order (arguments dropped)."""
        return [c.split()[0] for c in self.server.command_lines if c.split()]


async def start_server_at(server: FakeNodeServer, host: str) -> None:
    """``FakeNodeServer.start`` on another loopback address (one address per node)."""
    server._server = await asyncssh.listen(
        host,
        0,
        server_factory=lambda: _AuthServer(server),
        server_host_keys=[server.host_key],
        process_factory=server.handle,
        encoding=None,
        line_editor=False,
        allow_scp=False,
    )
    server.port = server._server.get_port()


@dataclass
class FlowsEnv:
    sm: async_sessionmaker[AsyncSession]
    clock: FakeClock
    box: SecretBox
    settings: Settings
    pool: SshPool
    clients: NodeClientPool
    github: FakeGithub
    lock: ReleaseLock
    fetcher: ReleaseFetcher
    deps: FlowDeps
    tmp_path: Path
    host_key: asyncssh.SSHKey
    nodes: dict[str, NodeHandle] = field(default_factory=dict)
    forgotten: list[int] = field(default_factory=list)
    slept: float = 0.0
    key_fingerprint: str | None = None
    runner: JobRunner | None = None
    plan_id: int = 0
    user_ids: dict[str, int] = field(default_factory=dict)
    extra_servers: list[FakeNodeServer] = field(default_factory=list)

    # -- runner ----------------------------------------------------------------------------------

    def new_runner(self, worker_id: str = "w-test") -> JobRunner:
        self.runner = JobRunner(
            self.sm,
            self.clock,
            build_handlers(self.deps),
            worker_id,
            lease_s=120,
            renew_every_s=10**6,
        )
        return self.runner

    async def step(self) -> bool:
        runner = self.runner or self.new_runner()
        return await runner.step()

    async def run_jobs(self, limit: int = 200) -> int:
        """Run claimable jobs until none is left; returns how many ran."""
        count = 0
        while count < limit and await self.step():
            count += 1
        return count

    # -- database --------------------------------------------------------------------------------

    async def write(self, fn: Callable[[AsyncSession], Awaitable[Any]]) -> Any:
        async with write_tx(self.sm) as session:
            return await fn(session)

    async def node_row(self, name: str) -> Node:
        async with read_session(self.sm) as session:
            return (await session.execute(select(Node).where(Node.name == name))).scalar_one()

    async def jobs(self, kind: str | None = None) -> list[Job]:
        async with read_session(self.sm) as session:
            stmt = select(Job).order_by(Job.id)
            if kind is not None:
                stmt = stmt.where(Job.kind == kind)
            return list((await session.execute(stmt)).scalars())

    async def job(self, job_id: int) -> Job:
        async with read_session(self.sm) as session:
            return (await session.execute(select(Job).where(Job.id == job_id))).scalar_one()

    async def audit(self, action: str | None = None) -> list[AuditLog]:
        async with read_session(self.sm) as session:
            stmt = select(AuditLog).order_by(AuditLog.id)
            if action is not None:
                stmt = stmt.where(AuditLog.action == action)
            return list((await session.execute(stmt)).scalars())

    async def state_rows(self, name: str) -> dict[str, NodeUserState]:
        node = await self.node_row(name)
        async with read_session(self.sm) as session:
            rows = (
                await session.execute(
                    select(User.username, NodeUserState)
                    .join(NodeUserState, NodeUserState.user_id == User.id)
                    .where(NodeUserState.node_id == node.id)
                )
            ).all()
        return dict(rows)

    async def set_node(self, name: str, **columns: Any) -> None:
        async with write_tx(self.sm) as session:
            await session.execute(update(Node).where(Node.name == name).values(**columns))

    async def pinned(self) -> str | None:
        async with read_session(self.sm) as session:
            return await node_ops.pinned_version(session)

    async def pin(self, version: str) -> None:
        async with write_tx(self.sm) as session:
            await node_ops.set_pinned_version(
                session, version, actor="admin:1", now=self.clock.now(), reason="admin"
            )

    # -- releases --------------------------------------------------------------------------------

    def serve_release(self, version: str, *, listed: bool = True, arch: str = "x86_64") -> str:
        """Make ``version`` downloadable (and listed in the lock file); returns the archive sha."""
        archive = good_tar(b"\x7fELF fake telemt " + version.encode() + bytes(range(200)))
        self.github.serve_release(archive, version=version, arch=arch)
        if listed:
            self.lock.entries[(version, asset_name(arch))] = sha(archive)  # type: ignore[index]
        return sha(archive)

    async def fetch_release(self, version: str, *, listed: bool = True) -> None:
        self.serve_release(version, listed=listed)
        async with write_tx(self.sm) as session:
            await node_ops.enqueue_release_fetch(
                session, version, actor="admin:1", now=self.clock.now()
            )
        await self.run_jobs()

    # -- nodes -----------------------------------------------------------------------------------

    async def add_node(
        self,
        name: str,
        *,
        index: int,
        status: str = "new",
        layout: str = "managed",
        mirrors: tuple[str, ...] = (),
        with_key: bool = True,
        pin_host_key: bool = True,
        api_auth: str = FAKE_API_AUTH,
        **node_kwargs: Any,
    ) -> NodeHandle:
        awg_ip = f"127.0.0.{10 + index}"
        telemt = FakeNode(
            VersionedState(name, self.clock, auth_header=api_auth, tls_domain=TLS_DOMAIN),
            FailurePlan(),
            base_url=f"http://{awg_ip}:9091",
        )
        helper = LinkedHelper(telemt)
        server = FakeNodeServer(
            host_key=self.host_key, authorized=self.key_fingerprint, helper=helper
        )
        await start_server_at(server, awg_ip)
        now = self.clock.now()
        async with write_tx(self.sm) as session:
            row = await nodes_domain.create_node(
                session,
                actor="cli",
                name=name,
                public_ipv4="93.184.216.34",
                # The domain refuses loopback node addresses (only 127.0.0.1, the panel's own
                # host), but the fake SSH/telemt servers of this rig must listen on loopback:
                # register with a private placeholder, then point the row at the test address.
                awg_ip=f"10.77.0.{10 + index}",
                tls_domain=TLS_DOMAIN,
                settings=self.settings,
                api_auth=api_auth,
                box=self.box,
                layout=layout,
                clock=self.clock,
                **node_kwargs,
            )
            values: dict[str, Any] = {"ssh_port": server.port, "status": status, "awg_ip": awg_ip}
            if with_key:
                key = await node_ops.ensure_ssh_key(session, box=self.box, actor="cli", now=now)
                values["ssh_key_id"] = key.id
                if self.key_fingerprint is None:
                    pem = self.box.open(key.private_key_enc, ssh_key_context(key.id))
                    self.key_fingerprint = asyncssh.import_private_key(pem).get_fingerprint()
            if pin_host_key:
                values["ssh_host_key"] = server.pinned
            await session.execute(update(Node).where(Node.id == row.id).values(**values))
            for index_, ip in enumerate(mirrors, start=1):
                await entry_points.create_entry_point(
                    session,
                    actor="cli",
                    node_id=row.id,
                    kind="mirror",
                    label=f"mirror-{index_}",
                    host=f"mirror{index_}-{name}.example.com",
                    tls_domain=TLS_DOMAIN,
                    mirror_source_ip=ip,
                    clock=self.clock,
                )
        server.authorized = self.key_fingerprint
        handle = NodeHandle(name, row.id, awg_ip, server, helper, telemt, api_auth)
        self.nodes[name] = handle
        self.extra_servers.append(server)
        return handle

    async def make_active(self, handle: NodeHandle, version: str = OLD_VERSION) -> None:
        """Skip the install: the node already runs ``version`` with every user applied."""
        helper = handle.helper
        helper.versions[version] = sha(b"x")
        helper.current = version
        helper.state = "active"
        helper.config = b'include = "access/access.toml"\n'
        await self.set_node(handle.name, status="active")

    async def add_users(self) -> None:
        today = today_msk(self.clock)
        async with write_tx(self.sm) as session:
            await ensure_system_plans(session, now=self.clock.now())
            plan = await plans.create_plan(
                session,
                actor="cli",
                code="m1",
                name="Month",
                kind="paid",
                devices=2,
                period_unit="month",
                period_count=1,
                price_minor=30000,
                clock=self.clock,
            )
            self.plan_id = plan.id
            for name, secret in SECRETS.items():
                user = await users.create_user(
                    session,
                    actor="cli",
                    username=name,
                    display_name=name.title(),
                    plan_id=plan.id,
                    expires_on=today + timedelta(days=30),
                    secret=secret,
                    clock=self.clock,
                )
                self.user_ids[name] = user.id


@pytest_asyncio.fixture
async def flows(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> AsyncIterator[FlowsEnv]:
    clock = FakeClock()
    box = SecretBox(bytes(range(32)))
    settings = Settings.model_validate(
        {
            "env": "dev",
            "base_url": "http://localhost",
            "paths": {"state_dir": str(tmp_path / "state")},
            "net": {
                "awg_subnet": "127.0.0.0/8",
                "awg_subnets": ["10.77.0.0/24"],
                "hub_awg_ip": HUB_IP,
                "probe_awg_ip": PROBE_IP,
            },
        }
    )
    github = FakeGithub()
    lock = ReleaseLock({})
    fetcher = ReleaseFetcher(tmp_path / "releases", lock, transport=github.transport)
    pool = SshPool()
    transports: dict[str, FakeNode] = {}

    def transport_for(base_url: str) -> Any:
        host = base_url.split("//", 1)[1].rsplit(":", 1)[0]
        return transports[host].transport

    clients = NodeClientPool(box, transport_factory=transport_for, timeouts=TEST_TIMEOUTS)
    holder: dict[str, FlowsEnv] = {}

    async def fake_sleep(seconds: float) -> None:
        env_ = holder["env"]
        env_.slept += seconds
        clock.advance(max(1, math.ceil(seconds)))

    deps = FlowDeps(
        sessionmaker=sessionmaker,
        clock=clock,
        box=box,
        settings=settings,
        pool=pool,
        clients=clients,
        fetcher=fetcher,
        sleep=fake_sleep,
        on_node_forgotten=lambda node_id: holder["env"].forgotten.append(node_id),
        timing=Timing(),
        required_helper_version="1.0.0",
    )
    env = FlowsEnv(
        sm=sessionmaker,
        clock=clock,
        box=box,
        settings=settings,
        pool=pool,
        clients=clients,
        github=github,
        lock=lock,
        fetcher=fetcher,
        deps=deps,
        tmp_path=tmp_path,
        host_key=asyncssh.generate_private_key("ssh-ed25519"),
    )
    holder["env"] = env
    original_add = env.add_node

    async def add_node(name: str, **kwargs: Any) -> NodeHandle:
        handle = await original_add(name, **kwargs)
        transports[handle.awg_ip] = handle.telemt
        return handle

    env.add_node = add_node  # type: ignore[method-assign]
    try:
        yield env
    finally:
        await pool.aclose()
        await clients.close()
        for handle in env.nodes.values():
            await handle.telemt.aclose()
        for server in env.extra_servers:
            await server.stop()
