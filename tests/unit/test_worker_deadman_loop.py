"""DeadmanLoop: what it reads, what it pings, what it never leaks (fakes and a fake clock)."""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.crypto import SecretBox
from mtpanel.db.engine import write_tx
from mtpanel.db.models import Setting
from mtpanel.timeutil import FakeClock
from mtpanel.worker import deadman
from mtpanel.worker.deadman import DEADMAN_URL_KEY, DeadmanLoop
from mtpanel.worker.notify import secret_context
from mtpanel.worker.runtime import ALLOWANCES_S, CRITICAL_LOOPS
from mtpanel.worker.state import WorkerState

T0 = 1_790_000_000
TOKEN = "6f1f1c2e-aaaa-bbbb-cccc-0123456789ab"
URL = f"https://hc-ping.example.org/{TOKEN}"
KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
PUBLIC = "93.184.216.34"

Handler = Callable[[httpx.Request], httpx.Response]


class Pinger:
    """A fake HTTP service behind an ``httpx.MockTransport``; records every request."""

    def __init__(self, status: int = 200, handler: Handler | None = None) -> None:
        self.status = status
        self.requests: list[httpx.Request] = []
        self._handler = handler

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self._handler is not None:
            return self._handler(request)
        return httpx.Response(self.status)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self))

    @property
    def urls(self) -> list[str]:
        return [str(r.url) for r in self.requests]


async def public_resolver(host: str, port: int) -> list[str]:
    return [PUBLIC]


class Rig:
    def __init__(self, sm: async_sessionmaker[AsyncSession], pinger: Pinger | None = None) -> None:
        self.sm = sm
        self.clock = FakeClock(T0)
        self.state = WorkerState()
        self.pinger = pinger or Pinger()
        self.box = SecretBox(KEY)
        self.loop = DeadmanLoop(
            sm,
            self.state,
            self.clock,
            client_factory=self.pinger.client,
            secret_box=self.box,
            resolver=public_resolver,
        )

    def beat_all(self, age: int = 0) -> None:
        for name in CRITICAL_LOOPS:
            self.state.beat(name, self.clock.now() - age)

    async def store_plain(self, value: object) -> None:
        async with write_tx(self.sm) as session:
            session.add(
                Setting(
                    key=DEADMAN_URL_KEY,
                    value_json=json.dumps(value),
                    value_enc=None,
                    updated_at=T0,
                    updated_by="test",
                )
            )

    async def store_raw_json(self, text: str) -> None:
        async with write_tx(self.sm) as session:
            session.add(
                Setting(
                    key=DEADMAN_URL_KEY,
                    value_json=text,
                    value_enc=None,
                    updated_at=T0,
                    updated_by="test",
                )
            )

    async def store_sealed(self, url: str, *, key: bytes = KEY, context: str | None = None) -> None:
        blob = SecretBox(key).seal(url, context or secret_context(DEADMAN_URL_KEY))
        async with write_tx(self.sm) as session:
            session.add(
                Setting(
                    key=DEADMAN_URL_KEY,
                    value_json=None,
                    value_enc=blob,
                    updated_at=T0,
                    updated_by="test",
                )
            )


@pytest.fixture
def rig(sessionmaker: async_sessionmaker[AsyncSession]) -> Rig:
    return Rig(sessionmaker)


def texts(caplog: pytest.LogCaptureFixture) -> str:
    """Every record except the database driver's own DEBUG chatter (it logs the test's seed SQL)."""
    return "\n".join(
        f"{r.name}|{r.getMessage()}"
        for r in caplog.records
        if not r.name.startswith(("aiosqlite", "sqlalchemy"))
    )


def assert_no_url_leak(caplog: pytest.LogCaptureFixture) -> None:
    blob = texts(caplog)
    assert TOKEN not in blob
    assert "6f1f1c2e" not in blob
    assert URL not in blob


# ---------------------------------------------------------------------------------------------
# Not configured
# ---------------------------------------------------------------------------------------------


async def test_without_a_setting_nothing_is_sent(rig: Rig) -> None:
    rig.beat_all()
    assert await rig.loop.step() is True
    assert rig.pinger.requests == []
    assert (rig.loop.ok_pings, rig.loop.fail_pings, rig.loop.errors) == (0, 0, 0)
    assert rig.loop.last_outcome == "not_configured"


@pytest.mark.parametrize("value", [None, ""])
async def test_an_empty_plain_value_means_not_configured(rig: Rig, value: object) -> None:
    await rig.store_plain(value)
    assert await rig.loop.step() is True
    assert rig.pinger.requests == []
    assert rig.loop.errors == 0
    assert rig.loop.last_outcome == "not_configured"


async def test_a_row_with_neither_value_means_not_configured(rig: Rig) -> None:
    async with write_tx(rig.sm) as session:
        session.add(
            Setting(
                key=DEADMAN_URL_KEY, value_json=None, value_enc=None, updated_at=T0, updated_by="t"
            )
        )
    assert await rig.loop.step() is True
    assert rig.pinger.requests == []
    assert rig.loop.last_outcome == "not_configured"


# ---------------------------------------------------------------------------------------------
# Healthy: GET <url>
# ---------------------------------------------------------------------------------------------


async def test_a_healthy_worker_sends_one_get_to_the_url(rig: Rig) -> None:
    await rig.store_plain(URL)
    rig.beat_all()
    assert await rig.loop.step() is True
    assert rig.pinger.urls == [URL]
    request = rig.pinger.requests[0]
    assert request.method == "GET"
    assert request.content == b""
    assert (rig.loop.ok_pings, rig.loop.fail_pings, rig.loop.errors) == (1, 0, 0)
    assert rig.loop.last_outcome == "ok"


async def test_every_step_is_one_request(rig: Rig) -> None:
    await rig.store_plain(URL)
    rig.beat_all()
    for _ in range(3):
        await rig.loop.step()
        rig.clock.advance(300)
        rig.beat_all()
    assert len(rig.pinger.requests) == 3
    assert rig.loop.ok_pings == 3


async def test_an_encrypted_url_is_decrypted_and_pinged(rig: Rig) -> None:
    await rig.store_sealed(URL)
    rig.beat_all()
    await rig.loop.step()
    assert rig.pinger.urls == [URL]


async def test_the_encrypted_value_wins_over_the_plain_one(rig: Rig) -> None:
    other = "https://other.example.org/zzz"
    async with write_tx(rig.sm) as session:
        session.add(
            Setting(
                key=DEADMAN_URL_KEY,
                value_json=json.dumps(other),
                value_enc=SecretBox(KEY).seal(URL, secret_context(DEADMAN_URL_KEY)),
                updated_at=T0,
                updated_by="t",
            )
        )
    rig.beat_all()
    await rig.loop.step()
    assert rig.pinger.urls == [URL]


async def test_the_url_is_read_again_every_step(rig: Rig) -> None:
    rig.beat_all()
    await rig.loop.step()
    assert rig.pinger.requests == []
    await rig.store_plain(URL)
    await rig.loop.step()
    assert rig.pinger.urls == [URL]
    async with write_tx(rig.sm) as session:
        row = await session.get(Setting, DEADMAN_URL_KEY)
        assert row is not None
        await session.delete(row)
    await rig.loop.step()
    assert rig.pinger.urls == [URL]  # nothing more after the setting was removed


async def test_the_master_key_is_loaded_lazily_and_only_for_an_encrypted_value(
    sessionmaker: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key_file = tmp_path / "master.key"
    key_file.write_bytes(KEY)
    key_file.chmod(0o600)
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(key_file))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    calls: list[int] = []
    real = deadman.load_master_key

    def counting() -> bytes:
        calls.append(1)
        return real()

    monkeypatch.setattr(deadman, "load_master_key", counting)
    pinger = Pinger()
    loop = DeadmanLoop(
        sessionmaker,
        WorkerState(),
        FakeClock(T0),
        client_factory=pinger.client,
        resolver=public_resolver,
        allowances_s={},
    )
    assert await loop.step() is True
    assert calls == []  # nothing stored, the key file is not touched
    r = Rig(sessionmaker, pinger)
    await r.store_sealed(URL)
    assert await loop.step() is True
    assert calls == [1]
    assert pinger.urls == [URL]
    await loop.step()
    assert calls == [1]  # the box is cached


# ---------------------------------------------------------------------------------------------
# Stale heartbeats: GET <url>/fail
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("stale", CRITICAL_LOOPS)
async def test_any_stale_critical_loop_switches_to_fail(rig: Rig, stale: str) -> None:
    await rig.store_plain(URL)
    rig.beat_all()
    rig.state.beat(stale, T0 - ALLOWANCES_S[stale] - 1)
    await rig.loop.step()
    assert rig.pinger.urls == [f"{URL}/fail"]
    assert (rig.loop.ok_pings, rig.loop.fail_pings, rig.loop.errors) == (0, 1, 0)
    assert rig.loop.last_outcome == "fail_sent"


@pytest.mark.parametrize("name", CRITICAL_LOOPS)
async def test_a_heartbeat_exactly_at_its_allowance_is_still_healthy(rig: Rig, name: str) -> None:
    await rig.store_plain(URL)
    rig.beat_all()
    rig.state.beat(name, T0 - ALLOWANCES_S[name])
    await rig.loop.step()
    assert rig.pinger.urls == [URL]


@pytest.mark.parametrize("name", CRITICAL_LOOPS)
async def test_one_second_past_the_allowance_is_stale(rig: Rig, name: str) -> None:
    await rig.store_plain(URL)
    rig.beat_all()
    rig.state.beat(name, T0 - ALLOWANCES_S[name] - 1)
    await rig.loop.step()
    assert rig.pinger.urls == [f"{URL}/fail"]


async def test_a_trailing_slash_and_a_query_survive_the_fail_switch(rig: Rig) -> None:
    await rig.store_plain(f"{URL}/?create=1")
    rig.beat_all(age=10_000)
    await rig.loop.step()
    assert rig.pinger.urls == [f"{URL}/fail?create=1"]


async def test_non_critical_loops_are_not_judged(rig: Rig) -> None:
    await rig.store_plain(URL)
    rig.beat_all()
    for name in ("hostinfo", "daily", "heartbeat", "deadman", "sdnotify"):
        rig.state.beat(name, T0 - 100_000)
    await rig.loop.step()
    assert rig.pinger.urls == [URL]


@pytest.mark.parametrize("silent", CRITICAL_LOOPS)
async def test_a_loop_that_never_beat_gets_one_allowance_after_the_start(
    rig: Rig, silent: str
) -> None:
    await rig.store_plain(URL)
    allowance = ALLOWANCES_S[silent]
    # this loop (and the worker) started at T0; `silent` has not beaten yet, the others have
    rig.clock.advance(allowance)
    for name in CRITICAL_LOOPS:
        if name != silent:
            rig.state.beat(name, rig.clock.now())
    await rig.loop.step()
    assert rig.pinger.urls == [URL]  # exactly one allowance after the start: still tolerated
    rig.clock.advance(1)
    for name in CRITICAL_LOOPS:
        if name != silent:
            rig.state.beat(name, rig.clock.now())
    await rig.loop.step()
    assert rig.pinger.urls == [URL, f"{URL}/fail"]


async def test_stale_loops_lists_only_the_judged_ones_sorted(rig: Rig) -> None:
    rig.beat_all(age=10_000)
    assert rig.loop.stale_loops(T0) == sorted(CRITICAL_LOOPS)
    rig.beat_all()
    assert rig.loop.stale_loops(T0) == []


async def test_default_allowances_are_the_runtimes_table_for_the_critical_loops(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    loop = DeadmanLoop(sessionmaker, WorkerState(), FakeClock(T0))
    assert loop._allowances == {name: ALLOWANCES_S[name] for name in CRITICAL_LOOPS}
    assert loop.interval_s == 300


async def test_custom_allowances_are_honoured(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    rig = Rig(sessionmaker)
    rig.loop = DeadmanLoop(
        sessionmaker,
        rig.state,
        rig.clock,
        client_factory=rig.pinger.client,
        resolver=public_resolver,
        allowances_s={"poller.fast": 10},
    )
    await rig.store_plain(URL)
    rig.state.beat("poller.fast", T0 - 10)
    await rig.loop.step()
    rig.state.beat("poller.fast", T0 - 11)
    await rig.loop.step()
    assert rig.pinger.urls == [URL, f"{URL}/fail"]


@pytest.mark.parametrize("interval", [0, -1, -300.5])
async def test_a_non_positive_interval_is_refused(
    sessionmaker: async_sessionmaker[AsyncSession], interval: float
) -> None:
    with pytest.raises(ValueError, match="interval_s"):
        DeadmanLoop(sessionmaker, WorkerState(), FakeClock(T0), interval_s=interval)


# ---------------------------------------------------------------------------------------------
# Status codes
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("status", [200, 201, 202, 204, 299])
async def test_2xx_is_success(rig: Rig, status: int) -> None:
    rig.pinger.status = status
    await rig.store_plain(URL)
    rig.beat_all()
    await rig.loop.step()
    assert (rig.loop.ok_pings, rig.loop.errors) == (1, 0)


@pytest.mark.parametrize("status", [199, 300, 301, 302, 307, 400, 401, 404, 429, 500, 503])
async def test_anything_else_is_an_error_not_an_exception(rig: Rig, status: int) -> None:
    rig.pinger.status = status
    await rig.store_plain(URL)
    rig.beat_all()
    assert await rig.loop.step() is True
    assert (rig.loop.ok_pings, rig.loop.fail_pings, rig.loop.errors) == (0, 0, 1)
    assert rig.loop.last_outcome == f"http_{status}"


async def test_a_rejected_fail_ping_is_an_error_too(rig: Rig) -> None:
    rig.pinger.status = 500
    await rig.store_plain(URL)
    rig.beat_all(age=10_000)
    await rig.loop.step()
    assert (rig.loop.fail_pings, rig.loop.errors) == (0, 1)


async def test_a_status_is_logged_without_the_url(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    rig.pinger.status = 503
    await rig.store_plain(URL)
    rig.beat_all()
    await rig.loop.step()
    assert "HTTP 503" in texts(caplog)
    assert_no_url_leak(caplog)


# ---------------------------------------------------------------------------------------------
# Redirects, bodies, errors
# ---------------------------------------------------------------------------------------------


@pytest.fixture
def real_client_with(monkeypatch: pytest.MonkeyPatch) -> Callable[[Pinger], None]:
    """Make ``default_client_factory`` build its real client, but over a mock transport."""
    real = httpx.AsyncClient

    def install(pinger: Pinger) -> None:
        def build(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
            return real(*args, transport=httpx.MockTransport(pinger), **kwargs)

        monkeypatch.setattr(deadman.httpx, "AsyncClient", build)

    return install


async def test_redirects_are_not_followed(
    sessionmaker: async_sessionmaker[AsyncSession], real_client_with: Callable[[Pinger], None]
) -> None:
    def redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    pinger = Pinger(handler=redirect)
    real_client_with(pinger)
    rig = Rig(sessionmaker, pinger)
    rig.loop = DeadmanLoop(
        sessionmaker, rig.state, rig.clock, resolver=public_resolver, secret_box=rig.box
    )  # the real default client factory
    await rig.store_plain(URL)
    rig.beat_all()
    await rig.loop.step()
    assert pinger.urls == [URL]  # the Location was not requested
    assert rig.loop.errors == 1
    assert rig.loop.last_outcome == "http_302"


class ExplodingStream(httpx.AsyncByteStream):
    """A response body that fails the test if anybody reads it."""

    def __init__(self) -> None:
        self.read = False
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        self.read = True
        raise AssertionError("the response body must not be read")
        yield b""

    async def aclose(self) -> None:
        self.closed = True


async def test_the_response_body_is_never_read(rig: Rig) -> None:
    stream = ExplodingStream()
    rig.pinger._handler = lambda request: httpx.Response(200, stream=stream)
    await rig.store_plain(URL)
    rig.beat_all()
    await rig.loop.step()
    assert stream.read is False
    assert stream.closed is True
    assert rig.loop.ok_pings == 1


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ConnectError("connect failed"),
        httpx.ReadTimeout("read timed out"),
        httpx.ConnectTimeout("connect timed out"),
        httpx.RemoteProtocolError("bad protocol"),
        httpx.InvalidURL("bad url"),
        RuntimeError("boom"),
        OSError("socket"),
    ],
)
async def test_a_failing_transport_is_counted_and_logged_by_class_only(
    rig: Rig, caplog: pytest.LogCaptureFixture, exc: Exception
) -> None:
    caplog.set_level(logging.DEBUG)

    def boom(request: httpx.Request) -> httpx.Response:
        # the text of a real httpx error carries the request URL and with it the token
        raise type(exc)(f"{exc} while requesting {request.url}")

    rig.pinger._handler = boom
    await rig.store_plain(URL)
    rig.beat_all()
    assert await rig.loop.step() is True
    assert (rig.loop.ok_pings, rig.loop.errors) == (0, 1)
    assert rig.loop.last_outcome == "error"
    assert type(exc).__name__ in texts(caplog)
    assert_no_url_leak(caplog)


async def test_cancellation_is_not_swallowed(rig: Rig) -> None:
    def cancel(request: httpx.Request) -> httpx.Response:
        raise asyncio.CancelledError

    rig.pinger._handler = cancel
    await rig.store_plain(URL)
    rig.beat_all()
    with pytest.raises(asyncio.CancelledError):
        await rig.loop.step()


async def test_a_hanging_service_is_cut_off_by_the_deadline(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(deadman, "_PING_DEADLINE_S", 0.05)
    gate = asyncio.Event()

    class Hanging(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            await gate.wait()
            return httpx.Response(200)

    rig.loop = DeadmanLoop(
        rig.sm,
        rig.state,
        rig.clock,
        client_factory=lambda: httpx.AsyncClient(transport=Hanging()),
        secret_box=rig.box,
        resolver=public_resolver,
    )
    await rig.store_plain(URL)
    rig.beat_all()
    assert await rig.loop.step() is True
    assert rig.loop.errors == 1
    assert "TimeoutError" in texts(caplog)
    assert_no_url_leak(caplog)


async def test_httpx_request_logs_do_not_carry_the_token(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    logging.getLogger("httpx").setLevel(logging.INFO)  # undo the pin another test may have made
    await rig.store_plain(URL)
    rig.beat_all()
    await rig.loop.step()
    httpx_records = [r for r in caplog.records if r.name == "httpx"]
    assert httpx_records, "httpx logs the request at INFO; the filter must have seen it"
    assert all(TOKEN not in r.getMessage() for r in httpx_records)
    assert any("hc-ping.example.org" in r.getMessage() for r in httpx_records)
    assert_no_url_leak(caplog)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "HTTP Request: GET https://hc.example.org/abc-123 200",
            "https://hc.example.org/[REDACTED]",
        ),
        ("GET https://hc.example.org?token=abc done", "https://hc.example.org/[REDACTED]"),
        ("GET https://h.example.org:8443/a/b?c=d x", "https://h.example.org:8443/[REDACTED]"),
        ("no url here", "no url here"),
    ],
)
def test_the_log_filter_blanks_url_paths(text: str, expected: str) -> None:
    record = logging.LogRecord("httpx", logging.INFO, __file__, 1, text, (), None)
    assert deadman._BlankUrlPaths().filter(record) is True
    assert expected in record.getMessage()
    assert "abc" not in record.getMessage() or "no url" in text


def test_the_log_filter_survives_a_record_that_cannot_be_rendered() -> None:
    record = logging.LogRecord("httpx", logging.INFO, __file__, 1, "%s %s", ("only one",), None)
    assert deadman._BlankUrlPaths().filter(record) is True
    assert "could not be rendered" in record.getMessage()


def test_the_httpx_filter_is_attached_once() -> None:
    deadman._protect_httpx_logs()
    deadman._protect_httpx_logs()
    filters = [
        f for f in logging.getLogger("httpx").filters if isinstance(f, deadman._BlankUrlPaths)
    ]
    assert len(filters) == 1


# ---------------------------------------------------------------------------------------------
# DNS resolution check
# ---------------------------------------------------------------------------------------------


def with_resolver(rig: Rig, resolver: Callable[[str, int], Any]) -> None:
    rig.loop = DeadmanLoop(
        rig.sm,
        rig.state,
        rig.clock,
        client_factory=rig.pinger.client,
        secret_box=rig.box,
        resolver=resolver,
    )


@pytest.mark.parametrize(
    "answers",
    [
        ["169.254.169.254"],
        ["127.0.0.1"],
        ["10.66.0.1"],
        ["192.168.1.1"],
        ["::1"],
        ["fe80::1%eth0"],
        ["::ffff:127.0.0.1"],
        [PUBLIC, "10.0.0.1"],
        ["10.0.0.1", PUBLIC],
        [],
        ["not-an-address"],
    ],
)
async def test_a_name_that_resolves_to_a_non_public_address_is_not_pinged(
    rig: Rig, answers: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    async def resolver(host: str, port: int) -> list[str]:
        return answers

    with_resolver(rig, resolver)
    await rig.store_plain(URL)
    rig.beat_all()
    assert await rig.loop.step() is True
    assert rig.pinger.requests == []
    assert (rig.loop.ok_pings, rig.loop.errors) == (0, 1)
    assert rig.loop.last_outcome == "blocked"
    assert_no_url_leak(caplog)


async def test_a_public_answer_is_pinged_and_the_resolver_gets_host_and_port(rig: Rig) -> None:
    seen: list[tuple[str, int]] = []

    async def resolver(host: str, port: int) -> list[str]:
        seen.append((host, port))
        return [PUBLIC, "2606:4700:4700::1111"]

    with_resolver(rig, resolver)
    await rig.store_plain("https://hc-ping.example.org:8443/abc")
    rig.beat_all()
    await rig.loop.step()
    assert seen == [("hc-ping.example.org", 8443)]
    assert rig.loop.ok_pings == 1
    seen.clear()
    async with write_tx(rig.sm) as session:
        row = await session.get(Setting, DEADMAN_URL_KEY)
        assert row is not None
        row.value_json = json.dumps(URL)
    await rig.loop.step()
    assert seen == [("hc-ping.example.org", 443)]  # the default port


async def test_a_failing_resolver_is_an_error_not_an_exception(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    async def resolver(host: str, port: int) -> list[str]:
        raise OSError(f"cannot resolve {host}")

    with_resolver(rig, resolver)
    await rig.store_plain(URL)
    rig.beat_all()
    assert await rig.loop.step() is True
    assert rig.pinger.requests == []
    assert rig.loop.errors == 1
    assert "OSError" in texts(caplog)
    assert_no_url_leak(caplog)


async def test_an_ip_literal_is_not_resolved(rig: Rig) -> None:
    async def resolver(host: str, port: int) -> list[str]:
        raise AssertionError("an IP literal needs no DNS")

    with_resolver(rig, resolver)
    await rig.store_plain("https://8.8.8.8/abc")
    rig.beat_all()
    await rig.loop.step()
    assert rig.pinger.urls == ["https://8.8.8.8/abc"]


# ---------------------------------------------------------------------------------------------
# A stored value that cannot be used
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "stored",
    [
        "http://hc-ping.example.org/abc",
        "https://user:pw@hc-ping.example.org/abc",
        "https://127.0.0.1/abc",
        "https://localhost/abc",
        "ftp://hc-ping.example.org/abc",
        "not a url",
    ],
)
async def test_a_stored_url_that_no_longer_validates_is_not_pinged(
    rig: Rig, stored: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    await rig.store_plain(stored)
    rig.beat_all()
    assert await rig.loop.step() is True
    assert rig.pinger.requests == []
    assert (rig.loop.errors, rig.loop.last_outcome) == (1, "invalid_url")
    assert stored not in texts(caplog)


async def test_an_undecryptable_value_disables_the_ping_without_detail(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    await rig.store_sealed(URL, key=OTHER_KEY)
    rig.beat_all()
    assert await rig.loop.step() is True
    assert rig.pinger.requests == []
    assert (rig.loop.errors, rig.loop.last_outcome) == (1, "undecryptable")
    assert "cannot decrypt" in texts(caplog)
    assert_no_url_leak(caplog)


async def test_a_value_sealed_for_another_setting_does_not_open(rig: Rig) -> None:
    await rig.store_sealed(URL, context="settings:smtp.password")
    rig.beat_all()
    await rig.loop.step()
    assert rig.pinger.requests == []
    assert rig.loop.last_outcome == "undecryptable"


async def test_a_missing_master_key_disables_the_ping(
    sessionmaker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE", raising=False)
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    pinger = Pinger()
    loop = DeadmanLoop(
        sessionmaker,
        WorkerState(),
        FakeClock(T0),
        client_factory=pinger.client,
        resolver=public_resolver,
        allowances_s={},
    )
    await Rig(sessionmaker, pinger).store_sealed(URL)
    assert await loop.step() is True
    assert pinger.requests == []
    assert loop.last_outcome == "undecryptable"


@pytest.mark.parametrize("text", ["{not json", "123", "[1]", '{"a": 1}', "true"])
async def test_a_plain_value_that_is_not_a_json_string_is_an_error(rig: Rig, text: str) -> None:
    await rig.store_raw_json(text)
    rig.beat_all()
    assert await rig.loop.step() is True
    assert rig.pinger.requests == []
    assert (rig.loop.errors, rig.loop.last_outcome) == (1, "invalid_setting")


# ---------------------------------------------------------------------------------------------
# Database trouble and transactions
# ---------------------------------------------------------------------------------------------


async def test_a_busy_database_backs_the_driver_off(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def busy() -> str | None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(rig.loop, "_load_url", busy)
    assert await rig.loop.step() is False
    assert rig.pinger.requests == []
    assert rig.loop.errors == 0


async def test_a_programming_error_in_the_database_layer_is_not_hidden(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken() -> str | None:
        raise ValueError("bug")

    monkeypatch.setattr(rig.loop, "_load_url", broken)
    with pytest.raises(ValueError, match="bug"):
        await rig.loop.step()


async def test_the_ping_is_refused_inside_a_write_transaction(rig: Rig) -> None:
    await rig.store_plain(URL)
    async with write_tx(rig.sm):
        with pytest.raises(RuntimeError, match="write_tx"):
            await rig.loop.step()
    assert rig.pinger.requests == []


async def test_no_transaction_is_open_while_the_request_is_in_flight(rig: Rig) -> None:
    from mtpanel.db.engine import in_write_tx

    seen: list[bool] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(in_write_tx())
        return httpx.Response(200)

    rig.pinger._handler = handler
    await rig.store_plain(URL)
    rig.beat_all()
    await rig.loop.step()
    assert seen == [False]
    # and the database is writable right away (no read transaction was left open)
    async with write_tx(rig.sm) as session:
        row = await session.get(Setting, DEADMAN_URL_KEY)
        assert row is not None
