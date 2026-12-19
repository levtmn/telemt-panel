"""Review round 1 of the admin bot (authorisation and leakage lens): regression tests."""

# ruff: noqa: PT018

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot import views
from mtpanel.bot.poller import BotPoller
from mtpanel.bot.types import TelegramAuthError
from mtpanel.crypto import SecretBox
from mtpanel.timeutil import FakeClock
from tests.unit.test_admin_bot_loop import Factory, make_loop, store_token
from tests.unit.test_admin_bot_support import (
    TOKEN,
    FakeApi,
    add_alert,
    make_core,
    message,
    texts,
)
from tests.unit.test_domain_support import make_box, make_clock

SM = async_sessionmaker[AsyncSession]
TOKEN2 = "987654321:AAFzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
def box() -> SecretBox:
    return make_box()


# -- bidi / control characters in stored names ---------------------------------------------------

HOSTILE = "ev‮il⁦x⁩‏\x07\x1b[31m\x00name"


def test_clean_strips_bidi_and_control_characters() -> None:
    out = views._clean(HOSTILE)
    for ch in "‮⁦⁩‏\x07\x1b\x00":
        assert ch not in out
    assert out.startswith("evil")


async def test_alert_text_has_no_bidi_or_control_characters(
    sessionmaker: SM, clock: FakeClock
) -> None:
    await add_alert(sessionmaker, title=HOSTILE)
    core = make_core(sessionmaker, clock)
    replies = await core.handle_update(message("/alerts"))
    for text in texts(replies):
        assert all(ch not in text for ch in "‮⁦⁩‏\x07\x1b\x00")


# -- token rotation during an authentication pause ----------------------------------------------


class Sleeper:
    def __init__(self, stop: asyncio.Event, clock: FakeClock, on_call: Any = None) -> None:
        self.calls: list[float] = []
        self.stop = stop
        self.clock = clock
        self.on_call = on_call

    async def __call__(self, delay: float, stop: asyncio.Event) -> None:
        self.calls.append(delay)
        self.clock.advance(int(delay))
        if self.on_call is not None:
            await self.on_call(len(self.calls))
        if len(self.calls) >= 40:
            self.stop.set()


async def test_token_rotation_ends_an_auth_pause_early(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory([[], TelegramAuthError(401)], [])
    stop = asyncio.Event()

    async def rotate(call_no: int) -> None:
        if call_no == 2:  # 60 s into the pause the admin saves a new token
            await store_token(sessionmaker, box, TOKEN2)

    sleeper = Sleeper(stop, clock, rotate)
    loop = make_loop(sessionmaker, clock, box, factory, sleeper=sleeper)
    loop.on_progress = lambda: stop.set() if len(factory.tokens) == 2 else None
    await asyncio.wait_for(loop.run(stop), 5)
    assert factory.tokens == [TOKEN, TOKEN2]
    assert len(sleeper.calls) < 20  # not the whole 600 s


# -- a stop request must not wait for a long poll ------------------------------------------------


class HangingApi(FakeApi):
    def __init__(self) -> None:
        super().__init__()
        self.cancelled = False

    async def get_updates(self, offset: int | None, poll_timeout_s: int) -> list[dict[str, Any]]:
        self.get_calls.append((offset, poll_timeout_s))
        if offset == -1:
            return []
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        return []


async def test_stop_cancels_a_pending_long_poll(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    api = HangingApi()
    loop = make_loop(sessionmaker, clock, box, lambda token: api)
    stop = asyncio.Event()
    task = asyncio.create_task(loop.run(stop))
    for _ in range(200):
        await asyncio.sleep(0.01)
        if len(api.get_calls) >= 2:
            break
    assert len(api.get_calls) >= 2  # the long poll is in flight
    stop.set()
    await asyncio.wait_for(task, 2)
    assert api.cancelled and api.closed


async def test_poll_once_with_a_set_stop_does_not_advance_the_offset(
    sessionmaker: SM, clock: FakeClock
) -> None:
    api = FakeApi([[], [message("/help", update_id=5)]])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()  # primes
    stop = asyncio.Event()
    stop.set()
    result = await poller.poll_once(stop)
    assert result.updates == 0 and poller.offset is None
    assert api.sent == []


@pytest.mark.parametrize(
    "data",
    ["ack:9223372036854775807", "ack:9223372036854775808", "ack:9999999999999999999", "ack:0"],
)
async def test_out_of_range_alert_ids_are_answered_as_closed(
    sessionmaker: SM, clock: FakeClock, data: str
) -> None:
    from tests.unit.test_admin_bot_support import callback

    core = make_core(sessionmaker, clock)
    replies = await core.handle_update(callback(data))
    assert [r.kind for r in replies] == ["answer"]
    assert core.counters["errors"] == 0
