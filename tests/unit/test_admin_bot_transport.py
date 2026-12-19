"""BotPoller (offset, priming, 401/429/network policy), the limiter and the aiogram adapter."""

# ruff: noqa: PT018, PT011, ASYNC109

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from aiogram import Bot
from aiogram.client.session.base import BaseSession
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot.aiogram_api import ALLOWED_UPDATES, AiogramApi
from mtpanel.bot.poller import (
    AUTH_PAUSE_S,
    BACKOFF_MAX_S,
    LONG_POLL_TIMEOUT_S,
    MAX_RETRY_AFTER_S,
    BotPoller,
)
from mtpanel.bot.ratelimit import SlidingWindowLimiter
from mtpanel.bot.types import (
    Button,
    TelegramApiError,
    TelegramAuthError,
    TelegramNetworkError,
    TelegramRateLimited,
)
from mtpanel.timeutil import FakeClock
from tests.unit.test_admin_bot_support import (
    ADMIN,
    TOKEN,
    FakeApi,
    add_alert,
    callback,
    get_alert,
    make_core,
    message,
)
from tests.unit.test_domain_support import make_clock

SM = async_sessionmaker[AsyncSession]


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


def upd(update_id: int, text: str = "/help") -> dict[str, Any]:
    return message(text, update_id=update_id)


# ---------------------------------------------------------------------------
# Sliding-window limiter (pure)
# ---------------------------------------------------------------------------


def test_limiter_boundaries() -> None:
    limiter = SlidingWindowLimiter(3, 10)
    assert [limiter.allow(1, 100) for _ in range(4)] == [True, True, True, False]
    assert limiter.allow(2, 100) is True  # another key
    assert limiter.allow(1, 109) is False  # (99, 109] still holds the three events
    assert limiter.allow(1, 110) is True  # events at 100 left the window exactly now
    # the rejected attempts were not recorded: after 100 only the 110 event remains
    assert [limiter.allow(1, 110) for _ in range(3)] == [True, True, False]


def test_limiter_rejects_nonsense_and_forgets_idle() -> None:
    with pytest.raises(ValueError):
        SlidingWindowLimiter(0, 10)
    with pytest.raises(ValueError):
        SlidingWindowLimiter(1, 0)
    limiter = SlidingWindowLimiter(1, 10)
    limiter.allow(5, 100)
    limiter.forget_idle(109)
    assert 5 in limiter._events
    limiter.forget_idle(110)
    assert limiter._events == {}


# ---------------------------------------------------------------------------
# Poller: priming and offset
# ---------------------------------------------------------------------------


async def test_first_poll_primes_from_latest_and_replays_nothing(
    sessionmaker: SM, clock: FakeClock
) -> None:
    old = [upd(41, "/status")]
    api = FakeApi([old, [upd(42)]])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    result = await poller.poll_once()
    assert api.get_calls == [(-1, 0)]
    assert (result.updates, result.delay_s) == (0, 0.0)
    assert poller.offset == 42
    assert api.sent == []  # the old command was discarded, not answered
    result = await poller.poll_once()
    assert api.get_calls[1] == (42, LONG_POLL_TIMEOUT_S)
    assert result.updates == 1
    assert [s[0] for s in api.sent] == [ADMIN]
    assert poller.offset == 43


async def test_priming_with_nothing_pending_keeps_offset_none(
    sessionmaker: SM, clock: FakeClock
) -> None:
    api = FakeApi([[], []])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()
    assert poller.offset is None and poller.primed
    await poller.poll_once()
    assert api.get_calls[1][0] is None


async def test_offset_moves_to_max_plus_one_and_never_back(
    sessionmaker: SM, clock: FakeClock
) -> None:
    api = FakeApi([[], [upd(10), upd(12), upd(11)], [upd(5)], []])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    for _ in range(4):
        await poller.poll_once()
    assert [c[0] for c in api.get_calls] == [-1, None, 13, 13]
    assert poller.offset == 13


async def test_offset_advances_even_when_the_handler_fails(
    sessionmaker: SM, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    core = make_core(sessionmaker, clock)

    async def boom(_: dict[str, Any]) -> Any:
        raise RuntimeError("x")

    monkeypatch.setattr(core, "handle_update", boom)
    api = FakeApi([[], [upd(7)], []])
    poller = BotPoller(api, core, clock)
    await poller.poll_once()
    await poller.poll_once()  # the exception escapes handle_update here, but must not loop
    assert poller.offset == 8


async def test_update_ids_that_are_not_ints_do_not_move_the_offset(
    sessionmaker: SM, clock: FakeClock
) -> None:
    bad = [{"update_id": "9"}, {"update_id": True}, {}]
    api = FakeApi([[], bad])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()
    await poller.poll_once()
    assert poller.offset is None


async def test_callback_flow_delivers_answer_then_edit(sessionmaker: SM, clock: FakeClock) -> None:
    alert_id = await add_alert(sessionmaker)
    api = FakeApi([[], [callback(f"ack:{alert_id}", update_id=3)]])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()
    await poller.poll_once()
    assert api.order == ["answer", "edit"]
    assert api.answers == [("cq-1", "Подтверждено")]
    assert api.edited[0][:2] == (ADMIN, 77)
    assert (await get_alert(sessionmaker, alert_id)).acked_at is not None


async def test_failing_edit_does_not_stop_the_answer_or_the_loop(
    sessionmaker: SM, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    alert_id = await add_alert(sessionmaker)
    api = FakeApi([[], [callback(f"ack:{alert_id}", update_id=3), upd(4)]])
    api.fail_edit = TelegramApiError(400)
    caplog.set_level(logging.DEBUG)
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()
    await poller.poll_once()
    assert api.answers == [("cq-1", "Подтверждено")]
    assert len(api.sent) == 1  # the next update was still served
    assert "TelegramApiError 400" in caplog.text


async def test_delivery_errors_of_any_kind_are_swallowed(
    sessionmaker: SM, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    api = FakeApi([[], [upd(1), upd(2)]])
    api.fail_send = ValueError(f"contains {TOKEN}")
    caplog.set_level(logging.DEBUG)
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()
    result = await poller.poll_once()
    assert result.updates == 2
    assert TOKEN not in caplog.text and "ValueError" in caplog.text


# ---------------------------------------------------------------------------
# Poller: failure policy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", [401, 403])
async def test_auth_error_pauses_for_ten_minutes_and_logs_once(
    sessionmaker: SM, clock: FakeClock, caplog: pytest.LogCaptureFixture, status: int
) -> None:
    assert AUTH_PAUSE_S == 600
    api = FakeApi(
        [[], TelegramAuthError(status), TelegramAuthError(status), TelegramAuthError(status)]
    )
    caplog.set_level(logging.DEBUG)
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()  # priming
    result = await poller.poll_once()
    assert (result.updates, result.delay_s) == (0, 600.0)
    calls = len(api.get_calls)
    # still paused: no network call, the remaining time is reported
    clock.advance(599)
    result = await poller.poll_once()
    assert (len(api.get_calls), result.delay_s) == (calls, 1.0)
    # the pause is over exactly at +600 s; a second 401 pauses again but is not logged again
    clock.advance(1)
    result = await poller.poll_once()
    assert len(api.get_calls) == calls + 1
    assert result.delay_s == 600.0
    clock.advance(600)
    await poller.poll_once()
    refused = [r for r in caplog.records if "refused the credentials" in r.getMessage()]
    assert len(refused) == 1
    assert str(status) in refused[0].getMessage()


async def test_auth_log_is_rearmed_by_a_success(
    sessionmaker: SM, clock: FakeClock, caplog: pytest.LogCaptureFixture
) -> None:
    api = FakeApi([[], TelegramAuthError(401), [], TelegramAuthError(401)])
    caplog.set_level(logging.DEBUG)
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()
    await poller.poll_once()
    clock.advance(600)
    await poller.poll_once()  # success
    await poller.poll_once()  # a new 401
    assert len([r for r in caplog.records if "refused the credentials" in r.getMessage()]) == 2


@pytest.mark.parametrize(
    ("retry_after", "expected"),
    [(0, 1.0), (1, 1.0), (7, 7.0), (60, 60.0), (61, 60.0), (100000, 60.0)],
)
async def test_429_honours_retry_after_with_a_cap(
    sessionmaker: SM, clock: FakeClock, retry_after: int, expected: float
) -> None:
    assert MAX_RETRY_AFTER_S == 60
    api = FakeApi([[], TelegramRateLimited(retry_after)])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()
    result = await poller.poll_once()
    assert result.delay_s == expected
    assert result.updates == 0


async def test_network_backoff_doubles_to_60_and_resets_on_success(
    sessionmaker: SM, clock: FakeClock
) -> None:
    errors: list[Any] = [TelegramNetworkError(None) for _ in range(9)]
    api = FakeApi([[], *errors, [], TelegramNetworkError(None)])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()
    delays = [(await poller.poll_once()).delay_s for _ in range(9)]
    assert delays == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0, 60.0]
    assert BACKOFF_MAX_S == 60.0
    await poller.poll_once()  # success
    assert (await poller.poll_once()).delay_s == 1.0  # reset


@pytest.mark.parametrize(
    "error", [TelegramApiError(500), TimeoutError(), OSError("boom"), RuntimeError("x")]
)
async def test_any_other_failure_backs_off_instead_of_crashing(
    sessionmaker: SM, clock: FakeClock, error: Exception
) -> None:
    api = FakeApi([error, error])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    assert (await poller.poll_once()).delay_s == 1.0
    assert (await poller.poll_once()).delay_s == 2.0
    assert not poller.primed


async def test_priming_failure_is_retried_until_it_works(
    sessionmaker: SM, clock: FakeClock
) -> None:
    api = FakeApi([TelegramNetworkError(None), [upd(5)], [upd(6)]])
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.poll_once()
    assert not poller.primed
    await poller.poll_once()
    assert poller.primed and poller.offset == 6
    await poller.poll_once()
    assert api.get_calls == [(-1, 0), (-1, 0), (6, LONG_POLL_TIMEOUT_S)]


async def test_close_closes_the_api_and_survives_its_failure(
    sessionmaker: SM, clock: FakeClock
) -> None:
    api = FakeApi()
    poller = BotPoller(api, make_core(sessionmaker, clock), clock)
    await poller.close()
    assert api.closed

    class Broken(FakeApi):
        async def close(self) -> None:
            raise RuntimeError("x")

    await BotPoller(Broken(), make_core(sessionmaker, clock), clock).close()


# ---------------------------------------------------------------------------
# aiogram adapter on a real Bot with a fake session (no network)
# ---------------------------------------------------------------------------


class FakeSession(BaseSession):
    """Answers every method from a queue of ``(http status, body)``; records what was asked."""

    def __init__(self) -> None:
        super().__init__()
        self.queue: list[tuple[int, dict[str, Any]] | Exception] = []
        self.requests: list[tuple[str, dict[str, Any]]] = []
        self.timeouts: list[int | None] = []
        self.closed = False

    async def close(self) -> None:
        self.closed = True

    async def make_request(self, bot: Bot, method: Any, timeout: int | None = None) -> Any:
        self.requests.append((method.__api_method__, method.model_dump(exclude_none=True)))
        self.timeouts.append(timeout)
        item = self.queue.pop(0)
        if isinstance(item, Exception):
            raise item
        status, body = item
        return self.check_response(bot, method, status, json.dumps(body)).result

    async def stream_content(self, *a: Any, **k: Any) -> Any:  # type: ignore[override]  # pragma: no cover
        raise NotImplementedError


def ok(result: Any) -> tuple[int, dict[str, Any]]:
    return 200, {"ok": True, "result": result}


def fail(code: int, description: str = "x", **parameters: Any) -> tuple[int, dict[str, Any]]:
    body: dict[str, Any] = {"ok": False, "error_code": code, "description": description}
    if parameters:
        body["parameters"] = parameters
    return code, body


@pytest.fixture
def adapter() -> tuple[AiogramApi, FakeSession]:
    session = FakeSession()
    return AiogramApi(TOKEN, bot=Bot(token=TOKEN, session=session)), session


async def test_adapter_get_updates_returns_plain_dicts(
    adapter: tuple[AiogramApi, FakeSession],
) -> None:
    api, session = adapter
    session.queue.append(ok([upd(5, "/status")]))
    result = await api.get_updates(5, 20)
    (item,) = result
    assert item["update_id"] == 5
    assert item["message"]["text"] == "/status"
    assert item["message"]["chat"] == {"id": ADMIN, "type": "private"}
    assert item["message"]["from"]["id"] == ADMIN
    method, params = session.requests[0]
    assert method == "getUpdates"
    assert params["offset"] == 5 and params["timeout"] == 20 and params["limit"] == 100
    assert params["allowed_updates"] == ALLOWED_UPDATES == ["message", "callback_query"]
    assert session.timeouts[0] == 35  # longer than the long poll, so the client does not give up


async def test_adapter_dicts_feed_the_core_unchanged(
    adapter: tuple[AiogramApi, FakeSession], sessionmaker: SM, clock: FakeClock
) -> None:
    api, session = adapter
    session.queue.append(ok([upd(1, "/help")]))
    (item,) = await api.get_updates(None, 0)
    replies = await make_core(sessionmaker, clock).handle_update(item)
    assert replies and replies[0].text.startswith("Команды администратора")


async def test_adapter_send_edit_answer(adapter: tuple[AiogramApi, FakeSession]) -> None:
    api, session = adapter
    session.queue += [ok({"message_id": 1, "date": 1, "chat": {"id": 1, "type": "private"}})] * 2
    session.queue.append(ok(True))
    buttons = ((Button("Подтвердить", "ack:5"), Button("Нет", "mute1h:5")), (Button("B", "ack:6"),))
    await api.send_message(ADMIN, "текст", buttons)
    await api.edit_message(ADMIN, 9, "новый", ())
    await api.answer_callback("cq", "я" * 500)
    send, edit, answer = (r[1] for r in session.requests)
    assert send["chat_id"] == ADMIN and send["text"] == "текст"
    assert api._bot.default.parse_mode is None  # plain text: no parse mode is ever applied
    rows = send["reply_markup"]["inline_keyboard"]
    assert [[b["callback_data"] for b in row] for row in rows] == [["ack:5", "mute1h:5"], ["ack:6"]]
    assert edit["message_id"] == 9 and edit.get("reply_markup") is None
    assert answer["callback_query_id"] == "cq" and answer["text"] == "я" * 200


async def test_adapter_empty_answer_text_is_omitted(
    adapter: tuple[AiogramApi, FakeSession],
) -> None:
    api, session = adapter
    session.queue.append(ok(True))
    await api.answer_callback("cq", "")
    assert "text" not in session.requests[0][1]


@pytest.mark.parametrize(
    ("response", "expected", "status"),
    [
        (fail(401, "Unauthorized"), TelegramAuthError, 401),
        (fail(403, "Forbidden: bot was blocked"), TelegramAuthError, 403),
        (fail(429, "Too Many Requests", retry_after=17), TelegramRateLimited, 429),
        (fail(500, "Internal"), TelegramApiError, None),
        (fail(400, "Bad Request"), TelegramApiError, None),
        (fail(409, "Conflict"), TelegramApiError, None),
        (fail(404, "Not Found"), TelegramApiError, None),
    ],
)
async def test_adapter_error_mapping(
    adapter: tuple[AiogramApi, FakeSession], response: Any, expected: type, status: int | None
) -> None:
    api, session = adapter
    session.queue.append(response)
    with pytest.raises(TelegramApiError) as info:
        await api.get_updates(None, 0)
    assert type(info.value) is expected
    assert info.value.status == status
    if expected is TelegramRateLimited:
        assert info.value.retry_after == 17  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "exc", [TimeoutError(), OSError("x"), ValueError("garbage"), RuntimeError("y")]
)
async def test_adapter_transport_failures_are_network_errors(
    adapter: tuple[AiogramApi, FakeSession], exc: Exception
) -> None:
    api, session = adapter
    session.queue.append(exc)
    with pytest.raises(TelegramNetworkError):
        await api.get_updates(None, 0)


async def test_adapter_exceptions_never_carry_the_token_or_a_cause(
    adapter: tuple[AiogramApi, FakeSession],
) -> None:
    api, session = adapter
    leak = f"https://api.telegram.org/bot{TOKEN}/getUpdates failed"
    cases: list[Any] = [
        fail(401, leak),
        fail(500, leak),
        fail(429, leak, retry_after=3),
        OSError(leak),
        RuntimeError(leak),
    ]
    for case in cases:
        session.queue.append(case)
        with pytest.raises(TelegramApiError) as info:
            await api.get_updates(None, 0)
        text = repr(info.value) + str(info.value)
        assert TOKEN not in text and TOKEN.split(":")[1] not in text
        assert info.value.__cause__ is None
        assert info.value.__suppress_context__ is True


async def test_adapter_repr_hides_the_token(adapter: tuple[AiogramApi, FakeSession]) -> None:
    api, _ = adapter
    assert TOKEN not in repr(api) and TOKEN.split(":")[1] not in repr(api)


async def test_adapter_close_closes_the_session(adapter: tuple[AiogramApi, FakeSession]) -> None:
    api, session = adapter
    await api.close()
    assert session.closed
