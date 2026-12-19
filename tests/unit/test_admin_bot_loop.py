"""AdminBotLoop: no-op when unconfigured, fingerprint rebuilds, token hygiene, run()."""

# ruff: noqa: PT018

from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot.types import TelegramAuthError
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import write_tx
from mtpanel.db.models import Setting
from mtpanel.timeutil import FakeClock
from mtpanel.worker.admin_bot import (
    ADMIN_BOT_ALLOWANCE_S,
    IDLE_PERIOD_S,
    LOOP_ADMIN_BOT,
    RECHECK_S,
    AdminBotLoop,
)
from mtpanel.worker.notify import BOT_TOKEN_KEY, secret_context
from tests.unit.test_admin_bot_support import ADMIN, SECRET, TOKEN, FakeApi, message
from tests.unit.test_domain_support import make_box, make_clock

SM = async_sessionmaker[AsyncSession]
TOKEN2 = "987654321:AAFzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
def box() -> SecretBox:
    return make_box()


async def store_token(
    sm: SM, box: SecretBox, token: str | None, *, context: str | None = None
) -> None:
    async with write_tx(sm) as session:
        if token is None:
            await session.merge(
                Setting(key=BOT_TOKEN_KEY, value_json=None, value_enc=None, updated_at=1)
            )
            return
        blob = box.seal(token, context or secret_context(BOT_TOKEN_KEY))
        await session.merge(
            Setting(key=BOT_TOKEN_KEY, value_json=None, value_enc=blob, updated_at=1)
        )


class Factory:
    """An ``api_factory`` that records the tokens it was given and hands out scripted fakes."""

    def __init__(self, *scripts: list[Any]) -> None:
        self.scripts = list(scripts)
        self.tokens: list[str] = []
        self.apis: list[FakeApi] = []

    def __call__(self, token: str) -> FakeApi:
        self.tokens.append(token)
        api = FakeApi(self.scripts.pop(0) if self.scripts else [])
        self.apis.append(api)
        return api


def make_loop(
    sm: SM, clock: FakeClock, box: SecretBox | None, factory: Any, admins: Any = (ADMIN,), **kw: Any
) -> AdminBotLoop:
    return AdminBotLoop(sm, clock, lambda: list(admins), secret_box=box, api_factory=factory, **kw)


def test_constants() -> None:
    assert LOOP_ADMIN_BOT == "bot.admin"
    assert RECHECK_S == 60
    assert ADMIN_BOT_ALLOWANCE_S == 180
    assert IDLE_PERIOD_S == 15.0


async def test_no_token_is_a_heartbeat_only_noop(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    factory = Factory()
    loop = make_loop(sessionmaker, clock, box, factory)
    beats: list[int] = []
    loop.on_progress = lambda: beats.append(1)
    assert await loop.step() is True
    assert await loop.step() is True
    assert beats == [1, 1]
    assert factory.tokens == [] and loop.builds == 0 and not loop.configured
    assert loop._delay_s == IDLE_PERIOD_S


async def test_empty_admin_list_is_a_noop_even_with_a_token(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, box, factory, admins=())
    beats: list[int] = []
    loop.on_progress = lambda: beats.append(1)
    assert await loop.step() is True
    assert beats == [1]
    assert factory.tokens == [] and not loop.configured


async def test_no_secret_box_means_not_configured(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, None, factory)
    assert await loop.step() is True
    assert factory.tokens == [] and not loop.configured


async def test_configured_loop_polls_and_answers(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory([[], [message("/help", update_id=9)]])
    loop = make_loop(sessionmaker, clock, box, factory)
    beats: list[int] = []
    loop.on_progress = lambda: beats.append(1)
    await loop.step()  # builds, primes
    assert factory.tokens == [TOKEN]
    assert loop.configured and loop.builds == 1
    await loop.step()
    (api,) = factory.apis
    assert [c[0] for c in api.get_calls] == [-1, None]
    assert len(api.sent) == 1 and api.sent[0][0] == ADMIN
    assert len(beats) == 2
    assert loop._delay_s == 0.0
    assert loop.core.counters["handled"] == 1


async def test_blob_is_rechecked_at_exactly_60_seconds(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory([], [])
    loop = make_loop(sessionmaker, clock, box, factory)
    await loop.step()
    await store_token(sessionmaker, box, TOKEN2)
    clock.advance(59)
    await loop.step()
    assert factory.tokens == [TOKEN] and not factory.apis[0].closed
    clock.advance(1)
    await loop.step()
    assert factory.tokens == [TOKEN, TOKEN2]
    assert factory.apis[0].closed  # the old transport was closed
    assert loop.builds == 2
    # the new transport starts from "latest" again
    assert factory.apis[1].get_calls[0] == (-1, 0)


async def test_resealed_same_token_rebuilds_but_unchanged_blob_does_not(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, box, factory)
    await loop.step()
    for _ in range(3):
        clock.advance(60)
        await loop.step()
    assert loop.builds == 1
    await store_token(sessionmaker, box, TOKEN)  # a fresh nonce -> a different blob
    clock.advance(60)
    await loop.step()
    assert loop.builds == 2


async def test_token_removed_drops_the_transport(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, box, factory)
    await loop.step()
    await store_token(sessionmaker, box, None)
    clock.advance(60)
    await loop.step()
    assert not loop.configured and factory.apis[0].closed
    n = len(factory.apis[0].get_calls)
    await loop.step()
    assert len(factory.apis[0].get_calls) == n


async def test_admins_removed_then_restored_rebuilds_and_reprimes(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    admins: list[int] = [ADMIN]
    factory = Factory()
    loop = AdminBotLoop(
        sessionmaker, clock, lambda: list(admins), secret_box=box, api_factory=factory
    )
    await loop.step()
    admins.clear()
    await loop.step()
    assert not loop.configured and factory.apis[0].closed
    admins.append(ADMIN)
    await loop.step()
    assert loop.builds == 2
    assert factory.apis[1].get_calls[0] == (-1, 0)


@pytest.mark.parametrize("why", ["wrong_context", "wrong_key", "bad_shape", "garbage"])
async def test_unusable_token_disables_the_bot_without_detail(
    sessionmaker: SM, clock: FakeClock, box: SecretBox, caplog: pytest.LogCaptureFixture, why: str
) -> None:
    secret_text = TOKEN if why != "bad_shape" else "not-a-token-" + SECRET
    if why == "wrong_context":
        await store_token(sessionmaker, box, TOKEN, context="settings:other")
    elif why == "wrong_key":
        await store_token(sessionmaker, SecretBox(bytes(32)), TOKEN)
    elif why == "garbage":
        async with write_tx(sessionmaker) as session:
            await session.merge(Setting(key=BOT_TOKEN_KEY, value_enc=b"x" * 64, updated_at=1))
    else:
        await store_token(sessionmaker, box, secret_text)
    caplog.set_level(logging.DEBUG)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, box, factory)
    assert await loop.step() is True
    assert factory.tokens == [] and not loop.configured
    assert TOKEN not in caplog.text and SECRET not in caplog.text
    assert any("admin bot" in r.getMessage() for r in caplog.records)


async def test_factory_failure_never_leaks_the_token(
    sessionmaker: SM, clock: FakeClock, box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    await store_token(sessionmaker, box, TOKEN)

    def boom(token: str) -> FakeApi:
        raise RuntimeError(f"cannot use {token}")

    caplog.set_level(logging.DEBUG)
    loop = make_loop(sessionmaker, clock, box, boom)
    assert await loop.step() is True
    assert not loop.configured
    assert TOKEN not in caplog.text and TOKEN.split(":")[1] not in caplog.text
    assert "RuntimeError" in caplog.text
    assert "Traceback" not in caplog.text


async def test_step_survives_and_hides_a_poller_failure(
    sessionmaker: SM, clock: FakeClock, box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory()
    loop = make_loop(sessionmaker, clock, box, factory)
    await loop.step()
    assert loop._poller is not None

    async def boom(*_args: Any) -> Any:
        raise RuntimeError(f"secret {TOKEN}")

    loop._poller.poll_once = boom  # type: ignore[method-assign]
    caplog.set_level(logging.DEBUG)
    beats: list[int] = []
    loop.on_progress = lambda: beats.append(1)
    assert await loop.step() is True
    assert beats == [1]
    assert loop._delay_s == IDLE_PERIOD_S
    assert TOKEN not in caplog.text and "RuntimeError" in caplog.text


async def test_auth_failure_logs_without_token_and_keeps_the_heartbeat(
    sessionmaker: SM, clock: FakeClock, box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory([[], TelegramAuthError(401)])
    caplog.set_level(logging.DEBUG)
    loop = make_loop(sessionmaker, clock, box, factory)
    beats: list[int] = []
    loop.on_progress = lambda: beats.append(1)
    await loop.step()
    await loop.step()
    assert loop._delay_s == 600.0
    assert len(beats) == 2
    assert TOKEN not in caplog.text


def test_repr_has_no_token(sessionmaker: SM, clock: FakeClock, box: SecretBox) -> None:
    loop = make_loop(sessionmaker, clock, box, Factory())
    assert repr(loop) == "AdminBotLoop(configured=False)"


# ---------------------------------------------------------------------------
# run()
# ---------------------------------------------------------------------------


class Sleeper:
    def __init__(self, clock: FakeClock, stop: asyncio.Event, stop_after: int) -> None:
        self.clock = clock
        self.stop = stop
        self.stop_after = stop_after
        self.calls: list[float] = []

    async def __call__(self, delay: float, stop: asyncio.Event) -> None:
        self.calls.append(delay)
        self.clock.advance(int(delay))
        if len(self.calls) >= self.stop_after:
            self.stop.set()


async def test_run_idles_when_unconfigured_and_stops(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    stop = asyncio.Event()
    sleeper = Sleeper(clock, stop, 3)
    loop = make_loop(sessionmaker, clock, box, Factory(), sleeper=sleeper)
    beats: list[int] = []
    loop.on_progress = lambda: beats.append(1)
    await asyncio.wait_for(loop.run(stop), 5)
    assert sleeper.calls == [IDLE_PERIOD_S] * 3
    assert len(beats) == 3  # one heartbeat per step, none missing while idle


async def test_run_waits_out_an_auth_pause_in_slices_that_keep_beating(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory([[], TelegramAuthError(403)])
    stop = asyncio.Event()
    sleeper = Sleeper(clock, stop, 20)
    loop = make_loop(sessionmaker, clock, box, factory, sleeper=sleeper)
    beats: list[int] = []
    loop.on_progress = lambda: beats.append(1)
    await asyncio.wait_for(loop.run(stop), 5)
    # step 1 (build + prime, delay 0): no sleep; step 2: 403 -> 600 s in 20 slices of 30 s
    assert sleeper.calls[:20] == [30.0] * 20
    assert sum(sleeper.calls[:20]) == 600
    assert len(beats) >= 2 + 19  # every slice but the last re-beats


async def test_run_closes_the_transport_on_stop(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory()
    stop = asyncio.Event()
    loop = make_loop(sessionmaker, clock, box, factory)
    loop.on_progress = stop.set  # stop right after the first step; its delay is 0 (no sleeping)
    await asyncio.wait_for(loop.run(stop), 5)
    assert factory.apis[0].closed
    assert not loop.configured
