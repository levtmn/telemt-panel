"""Telegram channel: request shape, status mapping, and that the bot token never leaks."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import traceback
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from mtpanel.channels import ChannelError, OutgoingMessage, RateLimiter
from mtpanel.channels import telegram as tg
from mtpanel.channels.telegram import MAX_TEXT_CHARS, TelegramChannel, is_valid_token, send
from mtpanel.logging_setup import setup_logging
from tests.unit.test_channels_core import FakeTime
from tests.unit.test_outbox_support import FAKE_TOKEN

SEND_URL = f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"
OK = {"ok": True, "result": {"message_id": 321, "chat": {"id": 123456789}}}

Handler = Callable[[httpx.Request], httpx.Response]


class Recorder:
    """A mock transport that records requests and answers with ``respond``."""

    def __init__(self, respond: Handler | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self._respond = respond or (lambda request: httpx.Response(200, json=OK))

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self._respond(request)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self))

    @property
    def last_json(self) -> dict[str, Any]:
        data = json.loads(self.requests[-1].content)
        assert isinstance(data, dict)
        return data


def answering(status: int, body: object = None, **kwargs: Any) -> Recorder:
    if body is None:
        return Recorder(lambda request: httpx.Response(status, **kwargs))
    return Recorder(lambda request: httpx.Response(status, json=body, **kwargs))


def raising(exc_factory: Callable[[httpx.Request], BaseException]) -> Recorder:
    def respond(request: httpx.Request) -> httpx.Response:
        raise exc_factory(request)

    return Recorder(respond)


async def call(rec: Recorder, text: str = "привет", **kwargs: Any) -> str:
    async with rec.client() as client:
        return await send(FAKE_TOKEN, 123456789, text, client=client, **kwargs)


def assert_no_token(*texts: object) -> None:
    secret_part = FAKE_TOKEN.split(":", 1)[1]
    for text in texts:
        assert FAKE_TOKEN not in str(text)
        assert secret_part not in str(text)


# --- request shape --------------------------------------------------------------------------


async def test_success_returns_the_message_id_as_text() -> None:
    rec = Recorder()
    assert await call(rec) == "321"
    assert len(rec.requests) == 1


async def test_request_goes_to_the_bot_api_over_post_with_plain_text() -> None:
    rec = Recorder()
    await call(rec, "Текст <b>не</b> разметка")
    request = rec.requests[0]
    assert request.method == "POST"
    assert str(request.url) == SEND_URL
    body = rec.last_json
    assert body["chat_id"] == 123456789
    assert body["text"] == "Текст <b>не</b> разметка"
    assert "parse_mode" not in body  # plain text, never HTML/Markdown
    assert body["link_preview_options"] == {"is_disabled": True}
    assert "reply_parameters" not in body
    assert request.headers["content-type"] == "application/json"


async def test_every_request_has_ten_second_timeouts() -> None:
    rec = Recorder()
    await call(rec)
    timeout = rec.requests[0].extensions["timeout"]
    assert timeout == {"connect": 10.0, "read": 10.0, "write": 10.0, "pool": 10.0}
    assert httpx.Timeout(10.0) == tg.TIMEOUT


@pytest.mark.parametrize("reply_to", ["55", 55, " 55 "])
async def test_reply_to_threads_the_message(reply_to: str | int) -> None:
    rec = Recorder()
    await call(rec, reply_to=reply_to)
    assert rec.last_json["reply_parameters"] == {
        "message_id": 55,
        "allow_sending_without_reply": True,
    }


@pytest.mark.parametrize("reply_to", [1, "1", " 1 "])
async def test_the_smallest_valid_reply_target_is_used(reply_to: str | int) -> None:
    rec = Recorder()
    await call(rec, reply_to=reply_to)
    assert rec.last_json["reply_parameters"]["message_id"] == 1


@pytest.mark.parametrize("reply_to", [None, "", "abc", "0", "-3", 0, -3, True, "5.5", "1" * 19])
async def test_an_unusable_reply_target_sends_a_standalone_message(
    reply_to: str | int | None,
) -> None:
    rec = Recorder()
    assert await call(rec, reply_to=reply_to) == "321"
    assert "reply_parameters" not in rec.last_json


@pytest.mark.parametrize(
    ("chat_id", "expected"),
    [
        (123456789, 123456789),
        ("123456789", 123456789),
        (" 42 ", 42),
        (-1001234567890, -1001234567890),
        ("-1001234567890", -1001234567890),
        ("@my_channel", "@my_channel"),
    ],
)
async def test_chat_id_is_normalised(chat_id: int | str, expected: int | str) -> None:
    rec = Recorder()
    async with rec.client() as client:
        await send(FAKE_TOKEN, chat_id, "x", client=client)
    assert rec.last_json["chat_id"] == expected


@pytest.mark.parametrize(
    "chat_id", ["", "   ", "abc", "12 34", "@ab", "1e5", True, "123456789012345678901"]
)
async def test_a_bad_chat_id_is_a_permanent_error_without_a_request(chat_id: int | str) -> None:
    rec = Recorder()
    async with rec.client() as client:
        with pytest.raises(ChannelError) as info:
            await send(FAKE_TOKEN, chat_id, "x", client=client)
    assert info.value.kind == "permanent"
    assert rec.requests == []


@pytest.mark.parametrize("text", ["", "   ", "\n\t "])
async def test_empty_text_is_a_permanent_error_without_a_request(text: str) -> None:
    rec = Recorder()
    with pytest.raises(ChannelError) as info:
        await call(rec, text)
    assert info.value.kind == "permanent"
    assert rec.requests == []


async def test_text_over_the_bot_api_limit_is_cut_with_an_ellipsis() -> None:
    rec = Recorder()
    await call(rec, "я" * (MAX_TEXT_CHARS + 500))
    sent = rec.last_json["text"]
    assert len(sent) == MAX_TEXT_CHARS == 4096
    assert sent.endswith("…")
    assert sent[:-1] == "я" * (MAX_TEXT_CHARS - 1)


async def test_text_at_the_limit_is_not_touched() -> None:
    rec = Recorder()
    await call(rec, "я" * MAX_TEXT_CHARS)
    assert rec.last_json["text"] == "я" * MAX_TEXT_CHARS


# --- token validation -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("token", "valid"),
    [
        (FAKE_TOKEN, True),
        ("1234567890:" + "A" * 35, True),
        ("123:" + "a" * 16, True),
        ("123:" + "a" * 15, False),  # too short
        ("12:" + "a" * 35, False),  # bot id too short
        ("1" * 16 + ":" + "a" * 35, False),  # bot id too long
        ("123456789:" + "a" * 129, False),
        ("123456789" + "a" * 35, False),  # no colon
        ("", False),
        ("123456789:" + "a" * 20 + "/../x", False),  # path traversal
        ("123456789:" + "a" * 20 + "?x=1", False),  # query injection
        ("123456789:" + "a" * 20 + "#frag", False),
        ("123456789:" + "a" * 20 + " ", False),
        ("123456789:" + "a" * 20 + "\n", False),
        ("١٢٣٤٥٦٧٨٩:" + "a" * 20, False),  # non-ASCII digits
    ],
)
def test_token_shape(token: str, valid: bool) -> None:
    assert is_valid_token(token) is valid


async def test_a_malformed_token_never_reaches_the_url() -> None:
    rec = Recorder()
    bad = "123456789:" + "a" * 20 + "/../../x"
    async with rec.client() as client:
        with pytest.raises(ChannelError) as info:
            await send(bad, 1, "x", client=client)
    assert info.value.kind == "permanent"
    assert rec.requests == []
    assert bad not in str(info.value)
    assert "a" * 20 not in str(info.value)


def test_non_string_token_is_invalid() -> None:
    assert is_valid_token(None) is False
    assert is_valid_token(123456789) is False


# --- status mapping -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (400, "permanent"),
        (401, "permanent"),
        (403, "permanent"),
        (404, "permanent"),
        (409, "permanent"),
        (410, "permanent"),
        (418, "permanent"),
        (422, "permanent"),
        (408, "transient"),
        (425, "transient"),
        (500, "transient"),
        (502, "transient"),
        (503, "transient"),
        (504, "transient"),
        (599, "transient"),
        (201, "transient"),
        (204, "transient"),
        (300, "transient"),
        (301, "transient"),
        (302, "transient"),
        (307, "transient"),
        (399, "transient"),
        (499, "permanent"),
        (429, "rate_limited"),
    ],
)
async def test_http_status_maps_to_an_error_kind(status: int, kind: str) -> None:
    rec = answering(status, {"ok": False, "error_code": status, "description": "Some failure"})
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert info.value.kind == kind
    assert f"HTTP {status}" in str(info.value)
    assert "Some failure" in str(info.value)


async def test_blocked_bot_message_is_shown() -> None:
    rec = answering(
        403,
        {"ok": False, "error_code": 403, "description": "Forbidden: bot was blocked by the user"},
    )
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert info.value.kind == "permanent"
    assert "bot was blocked by the user" in str(info.value)


@pytest.mark.parametrize(
    ("body", "headers", "expected"),
    [
        ({"parameters": {"retry_after": 7}}, {}, 7),
        ({"parameters": {"retry_after": "9"}}, {}, 9),
        ({}, {"Retry-After": "11"}, 11),
        ({"parameters": {"retry_after": 7}}, {"Retry-After": "11"}, 7),  # body wins
        ({"parameters": {"retry_after": 0}}, {}, 1),
        ({"parameters": {"retry_after": -4}}, {}, 1),
        ({"parameters": {"retry_after": 99999}}, {}, 3600),
        ({"parameters": {"retry_after": "soon"}}, {"Retry-After": "12"}, 12),
        ({"parameters": {"retry_after": True}}, {}, None),
        ({"parameters": "x"}, {}, None),
        ({}, {}, None),
        ({}, {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}, None),
    ],
)
async def test_rate_limit_retry_after(
    body: dict[str, Any], headers: dict[str, str], expected: int | None
) -> None:
    rec = answering(
        429,
        {"ok": False, "error_code": 429, "description": "Too Many Requests", **body},
        headers=headers,
    )
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert info.value.kind == "rate_limited"
    assert info.value.retry_after == expected


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, json={"ok": False, "description": "nope"}),
        httpx.Response(200, json={"ok": True}),
        httpx.Response(200, json={"ok": True, "result": {}}),
        httpx.Response(200, json={"ok": True, "result": {"message_id": "5"}}),
        httpx.Response(200, json={"ok": True, "result": {"message_id": True}}),
        httpx.Response(200, json={"ok": "true", "result": {"message_id": 5}}),
        httpx.Response(200, json=["not", "a", "dict"]),
        httpx.Response(200, text="<html>captive portal</html>"),
        httpx.Response(200, content=b""),
    ],
)
async def test_a_200_without_a_message_id_is_transient(response: httpx.Response) -> None:
    rec = Recorder(lambda request: response)
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert info.value.kind == "transient"


async def test_an_oversized_response_is_not_parsed() -> None:
    big = {"ok": True, "result": {"message_id": 5}, "padding": "x" * (70 * 1024)}
    rec = answering(200, big)
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert info.value.kind == "transient"


def _padded_ok_body(total_bytes: int) -> bytes:
    """A valid success answer whose JSON text is exactly ``total_bytes`` long."""
    head = json.dumps({"ok": True, "result": {"message_id": 5}, "pad": ""}, separators=(",", ":"))
    body = json.dumps(
        {"ok": True, "result": {"message_id": 5}, "pad": "x" * (total_bytes - len(head))},
        separators=(",", ":"),
    ).encode()
    assert len(body) == total_bytes
    return body


async def test_a_response_of_exactly_64_kib_is_still_parsed() -> None:
    rec = Recorder(lambda request: httpx.Response(200, content=_padded_ok_body(64 * 1024)))
    assert await call(rec) == "5"


async def test_a_response_one_byte_over_64_kib_is_not_parsed() -> None:
    rec = Recorder(lambda request: httpx.Response(200, content=_padded_ok_body(64 * 1024 + 1)))
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert info.value.kind == "transient"
    assert "without a message id" in str(info.value)


@pytest.mark.parametrize(
    ("headers", "body", "expected"),
    [
        ({"retry-after": "0"}, None, 1),
        ({"retry-after": "-7"}, None, 1),
        ({"retry-after": "1"}, None, 1),
        ({"retry-after": "9999999"}, None, 3600),
        ({}, {"parameters": {"retry_after": 0}}, 1),
        ({"retry-after": "5"}, {"parameters": {"retry_after": 12}}, 12),
        ({}, None, None),
    ],
)
def test_parse_retry_after_clamps_to_at_least_one_second(
    headers: dict[str, str], body: dict[str, Any] | None, expected: int | None
) -> None:
    assert tg._parse_retry_after(httpx.Response(429, headers=headers), body) == expected


def test_the_description_is_cut_at_exactly_160_characters() -> None:
    assert tg._description({"description": "q" * 160}, FAKE_TOKEN) == "q" * 160
    cut = tg._description({"description": "q" * 161}, FAKE_TOKEN)
    assert len(cut) == 160
    assert cut.endswith("…")


def test_a_missing_or_non_text_description_is_an_empty_string() -> None:
    assert tg._description(None, FAKE_TOKEN) == ""
    assert tg._description({"description": 42}, FAKE_TOKEN) == ""
    assert tg._description({"description": "Bad Request"}, FAKE_TOKEN) == "Bad Request"


async def test_non_json_error_bodies_still_map_by_status() -> None:
    rec = answering(502, text="<html>Bad gateway</html>")
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert info.value.kind == "transient"
    assert "Bad gateway" not in str(info.value)  # only Telegram's JSON description is shown


async def test_a_description_that_echoes_the_token_is_scrubbed() -> None:
    rec = answering(401, {"ok": False, "description": f"Unauthorized: bad token {FAKE_TOKEN}"})
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert_no_token(info.value, repr(info.value))
    assert "Unauthorized" in str(info.value)


async def test_a_long_description_is_bounded() -> None:
    rec = answering(400, {"ok": False, "description": "x" * 5000})
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert len(str(info.value)) < 300


# --- forced httpx errors carry the URL: the token must not survive -------------------------


def _url_exceptions() -> list[tuple[str, Callable[[httpx.Request], BaseException], str]]:
    def with_url(request: httpx.Request) -> str:
        return f"failure while calling {request.url}"

    return [
        ("connect", lambda r: httpx.ConnectError(with_url(r), request=r), "transient"),
        ("connect_timeout", lambda r: httpx.ConnectTimeout(with_url(r), request=r), "transient"),
        ("read_timeout", lambda r: httpx.ReadTimeout(with_url(r), request=r), "transient"),
        ("write_timeout", lambda r: httpx.WriteTimeout(with_url(r), request=r), "transient"),
        ("pool_timeout", lambda r: httpx.PoolTimeout(with_url(r), request=r), "transient"),
        ("read_error", lambda r: httpx.ReadError(with_url(r), request=r), "transient"),
        (
            "remote_protocol",
            lambda r: httpx.RemoteProtocolError(with_url(r), request=r),
            "transient",
        ),
        ("proxy_error", lambda r: httpx.ProxyError(with_url(r), request=r), "transient"),
        (
            "too_many_redirects",
            lambda r: httpx.TooManyRedirects(with_url(r), request=r),
            "transient",
        ),
        ("decoding", lambda r: httpx.DecodingError(with_url(r), request=r), "transient"),
        (
            "unsupported_protocol",
            lambda r: httpx.UnsupportedProtocol(with_url(r), request=r),
            "transient",
        ),
        (
            "http_status_error",
            lambda r: httpx.HTTPStatusError(with_url(r), request=r, response=httpx.Response(500)),
            "transient",
        ),
        ("oserror", lambda r: OSError(with_url(r)), "transient"),
        ("runtime", lambda r: RuntimeError(with_url(r)), "transient"),
        ("value", lambda r: ValueError(with_url(r)), "transient"),
        ("invalid_url", lambda r: httpx.InvalidURL(with_url(r)), "permanent"),
    ]


@pytest.mark.parametrize(
    ("name", "factory", "kind"), _url_exceptions(), ids=[c[0] for c in _url_exceptions()]
)
async def test_library_errors_are_mapped_and_the_token_is_scrubbed_everywhere(
    name: str, factory: Callable[[httpx.Request], BaseException], kind: str
) -> None:
    rec = raising(factory)
    with pytest.raises(ChannelError) as info:
        await call(rec)
    err = info.value
    assert err.kind == kind
    assert_no_token(str(err), repr(err), err.args, err.message)
    # No chained exception: the library error (which holds the request URL) is gone.
    assert err.__cause__ is None
    assert err.__context__ is None
    rendered = "".join(traceback.format_exception(err))
    assert_no_token(rendered)
    assert "failure while calling" not in rendered
    # Only the class name of the library error survives, never its text.
    if name not in ("invalid_url",):
        assert type(factory(httpx.Request("POST", SEND_URL))).__name__ in str(err)


async def test_cancellation_is_not_swallowed() -> None:
    rec = raising(lambda request: asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        await call(rec)


async def test_a_timeout_error_from_the_event_loop_is_transient() -> None:
    rec = raising(lambda request: TimeoutError(f"deadline for {request.url}"))
    with pytest.raises(ChannelError) as info:
        await call(rec)
    assert info.value.kind == "transient"
    assert_no_token(info.value)


# --- own client -----------------------------------------------------------------------------


async def test_without_a_client_a_short_lived_one_is_made_with_the_timeouts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec = Recorder()
    captured: dict[str, Any] = {}
    real = httpx.AsyncClient

    def factory(**kwargs: Any) -> httpx.AsyncClient:
        captured.update(kwargs)
        return real(transport=httpx.MockTransport(rec), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    assert await send(FAKE_TOKEN, 1, "x") == "321"
    assert captured["timeout"] == httpx.Timeout(10.0)
    assert captured["follow_redirects"] is False
    assert rec.requests[0].extensions["timeout"]["read"] == 10.0


async def test_the_shared_client_is_left_open() -> None:
    rec = Recorder()
    client = rec.client()
    await send(FAKE_TOKEN, 1, "x", client=client)
    await send(FAKE_TOKEN, 1, "y", client=client)
    assert not client.is_closed
    await client.aclose()
    assert len(rec.requests) == 2


# --- TelegramChannel ------------------------------------------------------------------------


def test_channel_repr_hides_the_token() -> None:
    channel = TelegramChannel(FAKE_TOKEN)
    assert_no_token(repr(channel), str(channel))
    assert repr(channel) == "TelegramChannel(<token hidden>)"


def test_channel_rejects_a_malformed_token_without_echoing_it() -> None:
    with pytest.raises(ValueError, match="malformed") as info:
        TelegramChannel("not-a-token-123")
    assert "not-a-token-123" not in str(info.value)


async def test_channel_sends_through_the_limiter_with_the_reply_target() -> None:
    rec = Recorder()
    ft = FakeTime()
    limiter = RateLimiter(1, 1.0, monotonic=ft.monotonic, sleep=ft.sleep)
    async with rec.client() as client:
        channel = TelegramChannel(FAKE_TOKEN, client=client, limiter=limiter)
        first = await channel.send(OutgoingMessage(recipient="123456789", body="one", reply_to="9"))
        second = await channel.send(OutgoingMessage(recipient="123456789", body="two"))
    assert (first, second) == ("321", "321")
    assert ft.sleeps == [1.0]  # the second message waited for the window
    bodies = [json.loads(r.content) for r in rec.requests]
    assert bodies[0]["reply_parameters"]["message_id"] == 9
    assert "reply_parameters" not in bodies[1]
    assert [b["text"] for b in bodies] == ["one", "two"]


def test_default_limiter_is_twenty_per_second() -> None:
    channel = TelegramChannel(FAKE_TOKEN)
    assert (channel._limiter.max_events, channel._limiter.per_seconds) == (20, 1.0)


async def test_channel_errors_propagate_with_their_kind() -> None:
    rec = answering(429, {"ok": False, "parameters": {"retry_after": 3}})
    async with rec.client() as client:
        channel = TelegramChannel(FAKE_TOKEN, client=client)
        with pytest.raises(ChannelError) as info:
            await channel.send(OutgoingMessage(recipient="1", body="x"))
    assert (info.value.kind, info.value.retry_after) == ("rate_limited", 3)


# --- logging --------------------------------------------------------------------------------


async def test_the_token_stays_out_of_logs_under_the_panel_logging_setup() -> None:
    stream = io.StringIO()
    setup_logging("DEBUG", stream=stream)
    rec = Recorder()
    await call(rec)
    rec_fail = raising(lambda r: httpx.ConnectError(f"cannot reach {r.url}", request=r))
    with pytest.raises(ChannelError) as info:
        await call(rec_fail)
    logging.getLogger("test").exception("send failed", exc_info=info.value)
    logging.getLogger("test").error("error: %s", info.value)
    assert_no_token(stream.getvalue())


async def test_even_httpx_info_lines_are_redacted_by_the_root_filter() -> None:
    stream = io.StringIO()
    setup_logging("INFO", stream=stream)
    logging.getLogger("httpx").setLevel(logging.INFO)  # a misconfigured deployment
    await call(Recorder())
    output = stream.getvalue()
    assert "api.telegram.org" in output  # httpx really logged the request line...
    assert_no_token(output)  # ...and the redacting filter removed the token


async def test_the_first_send_protects_the_httpx_logger_without_the_panel_logging_setup(
    caplog: pytest.LogCaptureFixture,
) -> None:
    httpx_logger = logging.getLogger("httpx")
    caplog.set_level(logging.INFO, logger="httpx")
    with caplog.at_level(logging.DEBUG):  # a plain capture handler: no redacting filter on it
        await call(Recorder())
        await call(Recorder())
    assert sum(isinstance(f, tg._RedactHttpxRecords) for f in httpx_logger.filters) == 1
    assert (
        'HTTP Request: POST https://api.telegram.org/bot[REDACTED]/sendMessage "HTTP/1.1 200 OK"'
        in caplog.text
    )
    assert_no_token(caplog.text)


def make_record(msg: str, *args: object) -> logging.LogRecord:
    return logging.LogRecord("httpx", logging.INFO, __file__, 1, msg, args or None, None)


@pytest.mark.parametrize(
    "url",
    [
        "https://api.telegram.org/bot123456:SHORTSECRET0123/sendMessage",  # below any pattern
        "https://api.telegram.org/bot123456789:AAFakeTokenForTests_0123456789abcde/sendMessage",
        "https://api.telegram.org/bot42:x/getMe?timeout=5",
    ],
)
def test_the_httpx_filter_removes_the_token_segment(url: str) -> None:
    token_part = url.split("/bot", 1)[1].split("/", 1)[0]
    for record in (
        make_record(f'HTTP Request: POST {url} "HTTP/1.1 200 OK"'),
        make_record('HTTP Request: POST %s "HTTP/1.1 %d OK"', url, 200),
    ):
        assert tg._RedactHttpxRecords().filter(record) is True
        assert token_part not in record.getMessage()
        assert record.args is None
        assert "/bot[REDACTED]" in record.getMessage()
        assert "api.telegram.org" in record.getMessage()


def test_the_httpx_filter_leaves_other_urls_alone() -> None:
    record = make_record('HTTP Request: GET https://example.com/path?a=1 "HTTP/1.1 200 OK"')
    assert tg._RedactHttpxRecords().filter(record) is True
    assert record.getMessage() == 'HTTP Request: GET https://example.com/path?a=1 "HTTP/1.1 200 OK"'


def test_the_httpx_filter_survives_a_record_that_cannot_be_formatted() -> None:
    record = make_record("%d items", "not a number")
    assert tg._RedactHttpxRecords().filter(record) is True
    assert record.getMessage() == "[log record could not be rendered]"


def test_the_httpx_filter_is_attached_only_once() -> None:
    httpx_logger = logging.getLogger("httpx")
    tg._protect_httpx_logs()
    tg._protect_httpx_logs()
    assert sum(isinstance(f, tg._RedactHttpxRecords) for f in httpx_logger.filters) == 1
