# ruff: noqa: F401, F811  (fixtures are imported and used as parameters)
"""Contract tests: one set of assertions, run against the fake telemt (always) and against a REAL
telemt 3.5.11 process (``-m contract``, needs the binary).

The fake is only worth something while it behaves like the real server, so every test here is
written once and parametrised over the two backends. The ``fake`` half is part of the normal run
(it pins the fake to the facts below); the ``real`` half is skipped unless ``MTPANEL_TELEMT_BIN``
names a telemt binary of the pinned version. Build one with::

    git clone --branch 3.5.11 https://github.com/telemt/telemt && cd telemt
    cargo build --locked --bin telemt          # target/debug/telemt is enough

and run::

    MTPANEL_TELEMT_BIN=/path/to/telemt .venv/bin/python -m pytest \\
        -o addopts="" -m contract tests/integration/test_telemt_client_contract.py

The real server is started from a throw-away config in a temp directory (loopback only, API on a
free port, ``auth_header`` set, no ``include`` split: the panel's file layout is not under test
here). It needs no network. Time is the real clock on that half: the file watcher applies a write
a few tens of milliseconds to three seconds after the answer, so :meth:`Backend.settle` polls.

What is pinned (measured on the real server, see ``fake_telemt/test_fake_fidelity.py``):

* create answers 202 / ``in_runtime=false`` and delete 202 / ``in_runtime=true`` (the answer is
  built before the watcher applies the change); patch / enable / disable of a user in the runtime
  are 200;
* JSON Merge Patch: omitted = unchanged, ``null`` = removed, ``0`` is a value (and a rate-limit
  pair that ends at 0 / 0 is removed);
* the node-side secret is readable from ``links.tls``; expirations come back as ``+00:00`` with
  chrono's ``AutoSi`` fraction; the revision is a SHA-256 that only content changes move;
* ``user_exists`` / ``last_user_forbidden`` are 409, an unknown user 404, a wrong ``Authorization``
  401, a rate limit the config validation refuses 400.
"""

from __future__ import annotations

import asyncio
import os
import re
import socket
import subprocess
import time
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
import pytest_asyncio

from mtpanel.crypto import secret_fingerprint
from mtpanel.telemt import (
    ClientTimeouts,
    TelemtAuthError,
    TelemtBadRequest,
    TelemtClient,
    TelemtConflict,
    TelemtNotFound,
    UserLimits,
)
from mtpanel.timeutil import FakeClock
from tests.integration.fake_telemt import SECRET_A, SECRET_B, SECRET_C
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode

BINARY_ENV = "MTPANEL_TELEMT_BIN"
AUTH = "contract-auth-header"
DOMAIN = "tls.example.com"
HOST = "203.0.113.10"
EXPIRY = 1792270740  # 2026-10-17T20:59:00Z
TAG = "0123456789abcdef0123456789abcdef"
REVISION = re.compile(r"[0-9a-f]{64}")
Factory = Callable[..., FakeNode]


def link_of(secret: str) -> str:
    return f"tg://proxy?server={HOST}&port=443&secret=ee{secret}{DOMAIN.encode().hex()}"


# ---------------------------------------------------------------------------
# the real server
# ---------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class RealTelemt:
    """One telemt process on loopback with a throw-away config."""

    def __init__(self, binary: Path, workdir: Path, users: dict[str, str]) -> None:
        self.api_port = _free_port()
        proxy_port = _free_port()
        users_toml = "\n".join(f'{name} = "{secret}"' for name, secret in users.items())
        (workdir / "telemt.toml").write_text(
            f"""
[general]
use_middle_proxy = false
log_level = "normal"

[general.modes]
classic = false
secure = false
tls = true

[general.links]
show = "*"
public_host = "{HOST}"
public_port = 443

[server]
port = {proxy_port}

[server.api]
enabled = true
listen = "127.0.0.1:{self.api_port}"
whitelist = ["127.0.0.0/8"]
auth_header = "{AUTH}"
minimal_runtime_enabled = false

[[server.listeners]]
ip = "127.0.0.1"
port = {proxy_port}

[censorship]
tls_domain = "{DOMAIN}"
tls_emulation = false
mask = false

[access.users]
{users_toml}
"""
        )
        self._log = (workdir / "telemt.log").open("wb")
        self._proc = subprocess.Popen(  # noqa: S603 - the binary is chosen by the developer
            [str(binary), "run", str(workdir / "telemt.toml")],
            cwd=workdir,
            stdout=self._log,
            stderr=subprocess.STDOUT,
            env={**os.environ, "RUST_LOG": "warn"},
        )
        self.base_url = f"http://127.0.0.1:{self.api_port}"
        self._wait_ready(workdir)

    def _wait_ready(self, workdir: Path) -> None:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                tail = (workdir / "telemt.log").read_text(errors="replace")[-1500:]
                raise RuntimeError(f"telemt exited with {self._proc.returncode}: {tail}")
            try:
                reply = httpx.get(
                    f"{self.base_url}/v1/health", headers={"Authorization": AUTH}, timeout=2.0
                )
            except httpx.HTTPError:
                time.sleep(0.1)
                continue
            if reply.status_code == 200:
                return
            time.sleep(0.1)
        raise RuntimeError("telemt did not become ready in 30 s")

    def stop(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
        self._log.close()


def _binary() -> Path:
    value = os.environ.get(BINARY_ENV)
    if not value or not Path(value).is_file():
        pytest.skip(f"set {BINARY_ENV} to a telemt 3.5.11 binary to run the contract tests")
    return Path(value)


@pytest.fixture(scope="module")
def real_telemt(tmp_path_factory: pytest.TempPathFactory) -> Iterator[RealTelemt]:
    """One shared real server (the tests use distinct user names)."""
    server = RealTelemt(_binary(), tmp_path_factory.mktemp("telemt"), {"base": SECRET_A})
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def real_telemt_factory(tmp_path: Path) -> Iterator[Callable[[dict[str, str]], RealTelemt]]:
    """A fresh real server per call (tests that need a known user set)."""
    started: list[RealTelemt] = []

    def make(users: dict[str, str]) -> RealTelemt:
        workdir = tmp_path / f"node{len(started)}"
        workdir.mkdir()
        started.append(RealTelemt(_binary(), workdir, users))
        return started[-1]

    yield make
    for server in started:
        server.stop()


# ---------------------------------------------------------------------------
# backends
# ---------------------------------------------------------------------------


@dataclass
class Backend:
    name: str
    base_url: str
    transport: httpx.AsyncBaseTransport | None
    clock: FakeClock | None
    clients: list[TelemtClient]

    def client(self, auth: str | None = AUTH, **kwargs: Any) -> TelemtClient:
        client = TelemtClient(
            self.base_url,
            auth,
            transport=self.transport,
            timeouts=ClientTimeouts(total=10.0),
            **kwargs,
        )
        self.clients.append(client)
        return client

    def now(self) -> int:
        return self.clock.now() if self.clock is not None else int(time.time())

    async def settle(self, client: TelemtClient, name: str, *, present: bool = True) -> None:
        """Wait until the running process reflects the last write (the file watcher is late)."""
        if self.clock is not None:
            return
        for _ in range(100):
            reply = await client.user(name)
            if present and reply is not None and reply.data.in_runtime:
                return
            if not present and (reply is None or not reply.data.in_runtime):
                # a deleted user disappears from the disk at once: wait for the runtime instead
                summary = await client.stats_summary()
                listed = await client.users()
                if summary.data.configured_users == len(listed.data):
                    return
            await asyncio.sleep(0.1)
        raise AssertionError(f"the runtime did not apply the write for {name!r} in 10 s")


BACKENDS = [
    pytest.param("fake", id="fake"),
    pytest.param("real", id="real", marks=pytest.mark.contract),
]


@pytest_asyncio.fixture(params=BACKENDS)
async def backend(request: pytest.FixtureRequest, fake_node: Factory) -> AsyncIterator[Backend]:
    if request.param == "fake":
        node = fake_node(
            "contract",
            auth_header=AUTH,
            initial_users={"base": SECRET_A},
            tls_domain=DOMAIN,
            link_hosts=(HOST,),
        )
        found = Backend("fake", node.base_url, node.transport, node.state.clock, [])
    else:
        server = request.getfixturevalue("real_telemt")
        found = Backend("real", server.base_url, None, None, [])
    yield found
    for client in found.clients:
        await client.aclose()


@pytest_asyncio.fixture(params=BACKENDS)
async def isolated(
    request: pytest.FixtureRequest, fake_node: Factory
) -> AsyncIterator[Callable[[dict[str, str]], Backend]]:
    """Builds a backend with exactly the given users (for the 'last user' rules)."""
    made: list[Backend] = []

    def make(users: dict[str, str]) -> Backend:
        if request.param == "fake":
            node = fake_node(
                "isolated",
                auth_header=AUTH,
                initial_users=users,
                tls_domain=DOMAIN,
                link_hosts=(HOST,),
            )
            found = Backend("fake", node.base_url, node.transport, node.state.clock, [])
        else:
            factory = request.getfixturevalue("real_telemt_factory")
            found = Backend("real", factory(users).base_url, None, None, [])
        made.append(found)
        return found

    yield make
    for found in made:
        for client in found.clients:
            await client.aclose()


# ---------------------------------------------------------------------------
# users
# ---------------------------------------------------------------------------


async def test_create_answers_202_and_the_secret_is_readable_from_the_links(
    backend: Backend,
) -> None:
    client = backend.client()
    reply = await client.create_user("c-create", SECRET_B, expiration=EXPIRY)
    assert (reply.status, reply.runtime_pending) == (202, True)
    assert REVISION.fullmatch(reply.revision)
    user = reply.data
    assert (user.username, user.enabled, user.in_runtime) == ("c-create", True, False)
    assert user.expiration_rfc3339 == "2026-10-17T20:59:00+00:00"
    assert user.expires_at == EXPIRY
    assert user.links.tls == (link_of(SECRET_B),)
    assert user.observed_secret(DOMAIN) == SECRET_B
    assert user.observed_secret_fp(DOMAIN) == secret_fingerprint(SECRET_B)
    await backend.settle(client, "c-create")
    again = await client.user("c-create")
    assert again is not None
    assert again.status == 200
    assert again.data.in_runtime is True
    assert again.data.links == user.links


async def test_a_duplicate_create_is_a_conflict_and_changes_nothing(backend: Backend) -> None:
    client = backend.client()
    await client.create_user("c-dup", SECRET_B)
    before = (await client.users()).revision
    with pytest.raises(TelemtConflict) as caught:
        await client.create_user("c-dup", SECRET_C)
    assert caught.value.user_exists
    assert (caught.value.status, caught.value.code) == (409, "user_exists")
    assert (await client.users()).revision == before
    reply = await client.user("c-dup")
    assert reply is not None
    assert reply.data.observed_secret(DOMAIN) == SECRET_B


async def test_the_listing_is_sorted_and_its_revision_is_the_one_of_a_single_read(
    backend: Backend,
) -> None:
    client = backend.client()
    for name in ("c-list-b", "c-list-a"):
        await client.create_user(name, SECRET_B)
    await backend.settle(client, "c-list-a")
    await backend.settle(client, "c-list-b")
    listing = await client.users()
    names = [user.username for user in listing.data]
    assert names == sorted(names)
    assert {"base", "c-list-a", "c-list-b"} <= set(names)
    single = await client.user("c-list-a")
    assert single is not None
    assert single.revision == listing.revision
    assert single.data in listing.data


async def test_an_unknown_user_is_absent_or_not_found(backend: Backend) -> None:
    client = backend.client()
    assert await client.user("c-ghost") is None
    assert await client.delete_user("c-ghost") is None
    for call in (
        client.patch_user("c-ghost", {"max_tcp_conns": 1}),
        client.enable_user("c-ghost"),
        client.disable_user("c-ghost"),
    ):
        with pytest.raises(TelemtNotFound) as caught:
            await call
        assert caught.value.is_missing_user
        assert caught.value.status == 404


async def test_merge_patch_sets_clears_and_treats_zero_as_a_value(backend: Backend) -> None:
    client = backend.client()
    await client.create_user("c-patch", SECRET_B)
    await backend.settle(client, "c-patch")
    full = await client.patch_user(
        "c-patch",
        {
            "max_tcp_conns": 5,
            "data_quota_bytes": 77,
            "max_unique_ips": 3,
            "user_ad_tag": TAG,
            "expiration_rfc3339": EXPIRY,
            "rate_limit_up_bps": 10,
            "rate_limit_down_bps": 20,
            "enabled": False,
        },
    )
    assert full.status == 200
    user = full.data
    assert (user.max_tcp_conns, user.data_quota_bytes, user.max_unique_ips) == (5, 77, 3)
    assert (user.user_ad_tag, user.expires_at, user.enabled) == (TAG, EXPIRY, False)
    assert (user.rate_limit_up_bps, user.rate_limit_down_bps) == (10, 20)

    cleared = await client.patch_user(
        "c-patch",
        {
            "max_tcp_conns": None,
            "data_quota_bytes": None,
            "max_unique_ips": None,
            "user_ad_tag": None,
            "expiration_rfc3339": None,
            "rate_limit_up_bps": None,
            "rate_limit_down_bps": None,
            "enabled": None,
            "secret": None,  # "unchanged"
        },
    )
    user = cleared.data
    assert (user.max_tcp_conns, user.data_quota_bytes, user.max_unique_ips) == (None, None, None)
    assert (user.user_ad_tag, user.expiration_rfc3339, user.enabled) == (None, None, True)
    assert (user.rate_limit_up_bps, user.rate_limit_down_bps) == (None, None)
    assert user.observed_secret(DOMAIN) == SECRET_B

    zero = (await client.patch_user("c-patch", {"data_quota_bytes": 0, "max_tcp_conns": 0})).data
    assert zero.data_quota_bytes == 0  # a stored zero is shown as a zero
    assert zero.max_tcp_conns is None  # a zero connection limit is "none"


async def test_the_two_rate_limit_directions_are_one_entry(backend: Backend) -> None:
    client = backend.client()
    await client.create_user("c-rate", SECRET_B)
    await backend.settle(client, "c-rate")

    async def pair(patch: dict[str, object]) -> tuple[int | None, int | None]:
        data = (await client.patch_user("c-rate", patch)).data
        return data.rate_limit_up_bps, data.rate_limit_down_bps

    assert await pair({"rate_limit_up_bps": 7}) == (7, None)
    assert await pair({"rate_limit_down_bps": 9}) == (7, 9)
    assert await pair({"rate_limit_up_bps": None}) == (None, 9)
    assert await pair({"rate_limit_down_bps": 0}) == (None, None)  # 0 / 0 removes the entry
    assert await pair({"rate_limit_up_bps": 4, "rate_limit_down_bps": 6}) == (4, 6)
    assert await pair({"rate_limit_up_bps": 0}) == (None, 6)


async def test_enable_and_disable_are_idempotent_and_the_override_is_removed_by_patch(
    backend: Backend,
) -> None:
    client = backend.client()
    await client.create_user("c-switch", SECRET_B)
    await backend.settle(client, "c-switch")
    assert (await client.disable_user("c-switch")).data.enabled is False
    assert (await client.disable_user("c-switch")).data.enabled is False
    assert (await client.enable_user("c-switch")).data.enabled is True
    assert (await client.enable_user("c-switch")).data.enabled is True
    assert (await client.patch_user("c-switch", {"enabled": False})).data.enabled is False
    assert (await client.patch_user("c-switch", {"enabled": True})).data.enabled is True
    assert (await client.patch_user("c-switch", {"enabled": False})).data.enabled is False
    assert (await client.patch_user("c-switch", {"enabled": None})).data.enabled is True


async def test_patching_the_secret_changes_the_links_and_its_case_is_kept(
    backend: Backend,
) -> None:
    client = backend.client()
    await client.create_user("c-secret", SECRET_B)
    await backend.settle(client, "c-secret")
    changed = await client.patch_user("c-secret", {"secret": SECRET_C})
    assert changed.data.links.tls == (link_of(SECRET_C),)
    assert changed.data.observed_secret_fp(DOMAIN) == secret_fingerprint(SECRET_C)
    upper = await client.patch_user("c-secret", {"secret": SECRET_C.upper()})
    assert upper.data.links.tls == (link_of(SECRET_C.upper()),)
    # whatever the case, it is the same secret
    assert upper.data.observed_secret_fp(DOMAIN) == secret_fingerprint(SECRET_C)


@pytest.mark.parametrize(
    ("sent", "shown"),
    [
        ("2026-10-17T20:59:00Z", "2026-10-17T20:59:00+00:00"),
        ("2026-10-17T23:59:00+03:00", "2026-10-17T20:59:00+00:00"),
        ("2026-10-17T20:59:00.5Z", "2026-10-17T20:59:00.500+00:00"),
        ("2026-10-17T20:59:00.123456Z", "2026-10-17T20:59:00.123456+00:00"),
        ("2026-10-17T20:59:00.123456789Z", "2026-10-17T20:59:00.123456789+00:00"),
        ("2026-10-17T20:59:00.1234567899Z", "2026-10-17T20:59:00.123456789+00:00"),
        ("2026-10-17t20:59:00z", "2026-10-17T20:59:00+00:00"),
        ("2026-10-17 20:59:00Z", "2026-10-17T20:59:00+00:00"),
    ],
)
async def test_expirations_come_back_as_plus_00_00_with_the_fraction_chrono_prints(
    backend: Backend, sent: str, shown: str
) -> None:
    """The panel only ever sends ``...Z`` without a fraction; these are the spellings an admin or
    an older tool may have put on the node, sent raw. The client must read what comes back."""
    client = backend.client()
    name = "c-exp-" + re.sub(r"\W", "", sent)[-12:]
    async with httpx.AsyncClient(
        transport=backend.transport,
        base_url=backend.base_url,
        headers={"Authorization": AUTH},
    ) as raw:
        created = await raw.post(
            "/v1/users", json={"username": name, "secret": SECRET_B, "expiration_rfc3339": sent}
        )
    assert created.status_code == 202
    assert created.json()["data"]["user"]["expiration_rfc3339"] == shown
    reply = await client.user(name)
    assert reply is not None
    assert reply.data.expiration_rfc3339 == shown
    assert reply.data.expires_at == EXPIRY  # the fraction does not move the second


async def test_the_client_sends_a_whole_second_zulu_expiry_whatever_it_is_given(
    backend: Backend,
) -> None:
    client = backend.client()
    stamp = "2026-10-17T23:59:00.9+03:00"
    reply = await client.create_user("c-zulu", SECRET_B, expiration=stamp)
    assert reply.data.expiration_rfc3339 == "2026-10-17T20:59:00+00:00"
    patched = await client.patch_user("c-zulu", {"expiration_rfc3339": EXPIRY + 3600})
    assert patched.data.expiration_rfc3339 == "2026-10-17T21:59:00+00:00"


async def test_delete_answers_202_and_a_second_delete_finds_nothing(backend: Backend) -> None:
    client = backend.client()
    await client.create_user("c-del", SECRET_B)
    await backend.settle(client, "c-del")
    reply = await client.delete_user("c-del")
    assert reply is not None
    assert (reply.status, reply.data.in_runtime, reply.runtime_pending) == (202, True, True)
    assert await client.user("c-del") is None  # gone from the disk at once
    assert await client.delete_user("c-del") is None
    await backend.settle(client, "c-del", present=False)
    assert "c-del" not in [user.username for user in (await client.users()).data]


async def test_the_last_user_cannot_be_deleted(
    isolated: Callable[[dict[str, str]], Backend],
) -> None:
    backend = isolated({"only": SECRET_A, "second": SECRET_B})
    client = backend.client()
    deleted = await client.delete_user("second")
    assert deleted is not None
    before = (await client.users()).revision
    with pytest.raises(TelemtConflict) as caught:
        await client.delete_user("only")
    assert caught.value.last_user_forbidden
    assert (caught.value.status, caught.value.code) == (409, "last_user_forbidden")
    assert [user.username for user in (await client.users()).data] == ["only"]
    assert (await client.users()).revision == before
    # a missing user is reported as missing even when it would be the last one
    assert await client.delete_user("second") is None


async def test_what_the_config_validation_refuses_is_a_bad_request(backend: Backend) -> None:
    client = backend.client()
    for limits in (
        UserLimits(rate_limit_up_bps=0),
        UserLimits(rate_limit_down_bps=0),
        UserLimits(rate_limit_up_bps=0, rate_limit_down_bps=0),
        UserLimits(rate_limit_up_bps=100_000_000_001),
        UserLimits(rate_limit_up_bps=1, rate_limit_down_bps=2**40),
    ):
        with pytest.raises(TelemtBadRequest) as caught:
            await client.create_user("c-bad", SECRET_B, limits=limits)
        assert (caught.value.status, caught.value.code) == (400, "bad_request")
    assert await client.user("c-bad") is None
    edge = await client.create_user(
        "c-edge", SECRET_B, limits=UserLimits(rate_limit_up_bps=100_000_000_000)
    )
    assert edge.data.rate_limit_up_bps == 100_000_000_000
    await backend.settle(client, "c-edge")
    with pytest.raises(TelemtBadRequest):
        await client.patch_user("c-edge", {"rate_limit_down_bps": 10**12})
    assert (await client.user("c-edge")).data.rate_limit_down_bps is None  # type: ignore[union-attr]


async def test_create_with_limits_and_disabled(backend: Backend) -> None:
    client = backend.client()
    limits = UserLimits(
        user_ad_tag=TAG,
        max_tcp_conns=16,
        data_quota_bytes=10**12,
        rate_limit_up_bps=1000,
        rate_limit_down_bps=2000,
        max_unique_ips=2,
    )
    user = (await client.create_user("c-lim", SECRET_B, enabled=False, limits=limits)).data
    assert user.enabled is False
    assert (user.user_ad_tag, user.max_tcp_conns, user.data_quota_bytes) == (TAG, 16, 10**12)
    assert (user.rate_limit_up_bps, user.rate_limit_down_bps, user.max_unique_ips) == (
        1000,
        2000,
        2,
    )


# ---------------------------------------------------------------------------
# revision and reload count
# ---------------------------------------------------------------------------


async def test_the_revision_moves_with_content_only_and_reloads_do_not_restart_the_process(
    backend: Backend,
) -> None:
    client = backend.client()
    await client.create_user("c-rev", SECRET_B)
    await backend.settle(client, "c-rev")
    info = (await client.system_info()).data
    first = (await client.users()).revision
    assert (await client.users()).revision == first  # reads do not move it
    assert (await client.health()).revision == first  # every endpoint reports the same one
    assert info.config_hash == first

    noop = await client.patch_user("c-rev", {"enabled": True})  # already enabled
    assert noop.revision == first
    empty = await client.patch_user("c-rev", {})
    assert empty.revision == first

    changed = await client.patch_user("c-rev", {"data_quota_bytes": 5})
    assert changed.revision != first
    assert REVISION.fullmatch(changed.revision)
    again = await client.patch_user("c-rev", {"data_quota_bytes": 5})
    assert again.revision == changed.revision

    await asyncio.sleep(0 if backend.clock is not None else 1.5)  # let the watcher count it
    after = (await client.system_info()).data
    assert after.config_reload_count > info.config_reload_count
    assert after.process_started_at_epoch_secs == info.process_started_at_epoch_secs
    assert after.config_hash == changed.revision


# ---------------------------------------------------------------------------
# statistics and status
# ---------------------------------------------------------------------------


async def test_status_endpoints(backend: Backend) -> None:
    client = backend.client()
    health = await client.health()
    assert (health.data.status, health.data.read_only, health.status) == ("ok", False, 200)
    ready = await client.ready()
    assert (ready.data.ready, ready.data.status, ready.data.reason) == (True, "ready", None)
    assert ready.data.admission_open is True
    assert ready.data.healthy_upstreams >= 1

    info = (await client.system_info()).data
    assert info.version == "3.5.11"
    assert info.uptime_seconds >= 0
    assert info.process_started_at_epoch_secs <= backend.now()
    assert abs(info.clock_skew(backend.now())) < 5

    summary = (await client.stats_summary()).data
    assert summary.configured_users >= 1
    assert summary.connections_total == 0
    assert summary.connections_bad_by_class == ()

    posture = (await client.security_posture()).data
    assert posture.api_auth_header_enabled is True
    assert posture.api_whitelist_enabled is True
    assert posture.api_read_only is False
    assert posture.telemetry_user_enabled is True

    domains = (await client.config_domains()).data
    assert domains.tls_domain == DOMAIN
    assert domains.all_domains == (DOMAIN,)


async def test_active_ips_is_empty_without_clients(backend: Backend) -> None:
    client = backend.client()
    reply = await client.active_ips()
    assert reply.data.by_user() == {}
    assert reply.status == 200
    assert REVISION.fullmatch(reply.revision)


async def test_a_fresh_user_has_no_traffic_and_no_connections(backend: Backend) -> None:
    client = backend.client()
    await client.create_user("c-idle", SECRET_B)
    await backend.settle(client, "c-idle")
    user = (await client.user("c-idle")).data  # type: ignore[union-attr]
    assert (user.current_connections, user.total_octets, user.active_unique_ips) == (0, 0, 0)
    assert user.active_unique_ips_list == ()


# ---------------------------------------------------------------------------
# authorization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("header", ["wrong-header", None, AUTH.upper()])
async def test_a_wrong_or_missing_header_is_a_401(backend: Backend, header: str | None) -> None:
    client = backend.client(header)
    with pytest.raises(TelemtAuthError) as caught:
        await client.health()
    assert (caught.value.status, caught.value.code) == (401, "unauthorized")
    assert caught.value.tried_previous is False


async def test_the_previous_header_is_tried_once_and_remembered(backend: Backend) -> None:
    client = backend.client("rotated-away", auth_header_prev=AUTH)
    health = await client.health()
    assert health.auth_slot == "previous"
    assert client.auth_slot == "previous"
    assert (await client.health()).auth_slot == "previous"
    with pytest.raises(TelemtAuthError) as caught:
        await backend.client("nope", auth_header_prev="nope-either").health()
    assert caught.value.tried_previous is True
