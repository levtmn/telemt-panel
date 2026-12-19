"""Robustness and safety pins of the telemt client found by the robustness review.

Each test names the failure it prevents: a decompression bomb inflating inside httpx, a header
that HTTP/1.1 cannot carry looking like a flaky network, a secret-shaped ``code`` reaching an
exception message, and a non-telemt answer "confirming" an ``Authorization`` value (which would let
the caller finish a key rotation the node has never seen).
"""

from __future__ import annotations

import contextlib
import gzip
import json
import zlib
from collections.abc import AsyncIterator

import httpx
import pytest

from mtpanel.telemt import (
    TelemtAuthError,
    TelemtClient,
    TelemtError,
    TelemtServerError,
    safe_error_code,
)
from mtpanel.telemt.models import Count, SystemInfo, UserInfo
from tests.unit.test_telemt_support import (
    AUTH,
    AUTH_PREV,
    BASE_URL,
    OTHER_SECRET,
    Wire,
    client_for,
    err,
    ok,
    user_json,
)

HEALTH = {"status": "ok", "read_only": False}
ENVELOPE = json.dumps({"ok": True, "data": HEALTH, "revision": "r"}).encode()


class Body(httpx.AsyncByteStream):
    """A response body that records whether anybody read or released it."""

    def __init__(self, *chunks: bytes) -> None:
        self.chunks = chunks
        self.iterated = False
        self.closed = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        self.iterated = True
        for chunk in self.chunks:
            yield chunk

    async def aclose(self) -> None:
        self.closed += 1


# ---------------------------------------------------------------------------
# the request asks for an uncompressed answer
# ---------------------------------------------------------------------------


async def test_every_request_says_accept_encoding_identity() -> None:
    wire = Wire(ok(HEALTH), ok(user_json()), ok([]))
    async with client_for(wire) as client:
        await client.health()
        await client.user("alice")
        await client.users()
    assert [r.headers["accept-encoding"] for r in wire.requests] == ["identity"] * 3


# ---------------------------------------------------------------------------
# a compressed answer is refused unread (decompression bomb)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "encoding",
    [
        "gzip",
        "GZIP",
        "deflate",
        "br",
        "zstd",
        " gzip ",
        "gzip, identity",
        "identity, gzip",
        "x-foo",
    ],
)
@pytest.mark.parametrize("status", [200, 401, 404, 500])
async def test_a_content_encoded_answer_is_refused_without_reading_it(
    encoding: str, status: int
) -> None:
    body = Body(gzip.compress(ENVELOPE))
    wire = Wire(httpx.Response(status, headers={"content-encoding": encoding}, stream=body))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert str(caught.value) == "telemt GET /v1/health: unsupported content encoding"
    assert caught.value.status is None  # not a statement about the node's status, a refusal
    assert caught.value.__context__ is None
    assert not body.iterated  # not one byte was pulled out of the stream
    assert body.closed >= 1  # and the connection was released
    assert len(wire.requests) == 1  # a 401 behind an encoding does not start the fallback


async def test_two_content_encoding_header_lines_are_both_looked_at() -> None:
    headers = [("content-encoding", "identity"), ("content-encoding", "gzip")]
    body = Body(b"x")
    wire = Wire(httpx.Response(200, headers=headers, stream=body))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="unsupported content encoding"):
            await client.health()
    assert not body.iterated


@pytest.mark.parametrize("encoding", ["identity", "IDENTITY", "", " ", "identity, identity"])
async def test_identity_or_an_empty_content_encoding_is_fine(encoding: str) -> None:
    wire = Wire(
        httpx.Response(200, headers={"content-encoding": encoding}, stream=Body(ENVELOPE)),
    )
    async with client_for(wire) as client:
        assert (await client.health()).data.status == "ok"


@pytest.mark.parametrize("compress", [gzip.compress, zlib.compress], ids=["gzip", "deflate"])
async def test_a_decompression_bomb_is_never_inflated(compress: object) -> None:
    # 64 MiB of zeros are ~64 KiB on the wire; the transport must not even hand the bytes over.
    bomb = compress(b"0" * (64 * 1024 * 1024))  # type: ignore[operator]
    assert len(bomb) < 200_000
    encoding = "gzip" if compress is gzip.compress else "deflate"
    body = Body(bomb[:1000], bomb[1000:])
    wire = Wire(httpx.Response(200, headers={"content-encoding": encoding}, stream=body))
    async with client_for(wire, max_response_bytes=1024) as client:
        with pytest.raises(TelemtServerError, match="unsupported content encoding"):
            await client.health()
    assert not body.iterated


# ---------------------------------------------------------------------------
# a header HTTP/1.1 cannot carry is a configuration error, not a network error
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["abc ", " abc", " ", "  ", f"{AUTH} ", f" {AUTH}"])
def test_an_auth_header_with_an_edge_space_is_refused_up_front(value: str) -> None:
    with pytest.raises(
        ValueError, match=r"^auth_header must be .* without edge spaces$"
    ) as current:
        TelemtClient(BASE_URL, value)
    with pytest.raises(
        ValueError, match=r"^auth_header_prev must be .* without edge spaces$"
    ) as previous:
        TelemtClient(BASE_URL, AUTH, auth_header_prev=value)
    for caught in (current, previous):
        assert AUTH not in str(caught.value)
        assert "abc" not in str(caught.value)


def test_inner_spaces_are_part_of_the_value() -> None:
    assert TelemtClient(BASE_URL, "Bearer  two  spaces").base_url == BASE_URL


# ---------------------------------------------------------------------------
# a secret-shaped token is never kept as an error code
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "kept"),
    [
        (OTHER_SECRET, False),  # 32 hex, starts with a letter: a well-formed token otherwise
        ("a" * 32, False),
        ("f" * 64, False),
        (f"bad_{OTHER_SECRET}", False),
        (f"{OTHER_SECRET}_bad", False),
        (f"ee{OTHER_SECRET}746c732e6578616d706c65"[:64], False),  # head of an ee link
        ("a" * 31, True),  # one digit short of a secret
        ("a" * 31 + "_" + "a", True),
        (("a" * 15 + "_") * 4, True),  # no 32-run: the underscores break it
        ("a" * 31 + "g", True),  # 31 hex then a non-hex letter
        ("user_exists", True),
        ("x" * 64, True),
        ("deadbeef_" * 7, True),
    ],
)
def test_a_32_hex_digit_run_is_not_a_telemt_code(value: str, kept: bool) -> None:
    assert safe_error_code(value) == (value if kept else None)


@pytest.mark.parametrize("status", [400, 401, 404, 409, 500])
async def test_a_secret_echoed_as_the_error_code_does_not_reach_the_message(status: int) -> None:
    wire = Wire(err(status, OTHER_SECRET), err(status, OTHER_SECRET))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(Exception) as caught:  # noqa: PT011
            await client.health()
    text = f"{caught.value!s} {caught.value!r} {vars(caught.value)!r}"
    assert OTHER_SECRET not in text
    assert getattr(caught.value, "code", "x") is None


# ---------------------------------------------------------------------------
# only telemt's own envelope confirms an Authorization value
# ---------------------------------------------------------------------------

NOT_TELEMT: list[tuple[str, httpx.Response]] = [
    ("empty 200 (gray_action=200)", httpx.Response(200, content=b"")),
    ("html 200", httpx.Response(200, text="<html>welcome</html>")),
    ("json 200 that is no envelope", httpx.Response(200, json={"hello": "world"})),
    ("proxy 502 page", httpx.Response(502, text="<h1>Bad Gateway</h1>")),
    ("proxy 504", httpx.Response(504)),
    ("plain 500", httpx.Response(500, text="oops")),
    ("404 page", httpx.Response(404, text="<html>nope</html>")),
    ("409 without envelope", httpx.Response(409, text="conflict")),
    ("ok false without error object", httpx.Response(500, json={"ok": False})),
    ("ok false with error not an object", httpx.Response(500, json={"ok": False, "error": "x"})),
    ("ok true on an error status", httpx.Response(500, json={"ok": True})),
    ("redirect", httpx.Response(302, headers={"location": "http://198.51.100.7/"})),
    (
        "oversized error body",
        httpx.Response(500, content=b'{"ok":false,"error":{"code":"x"}}' + b" " * 70_000),
    ),
    ("api_disabled (answered before the gate)", err(503, "api_disabled")),
]


@pytest.mark.parametrize(
    "response", [r for _, r in NOT_TELEMT], ids=[name for name, _ in NOT_TELEMT]
)
async def test_an_answer_that_is_not_telemts_does_not_confirm_a_header(
    response: httpx.Response,
) -> None:
    wire = Wire(response)
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtError):
            await client.health()
        assert client.auth_slot is None
    assert wire.auth == [AUTH]  # and it did not look like a rejection either: no second try


async def test_a_non_telemt_answer_to_the_previous_header_confirms_nothing() -> None:
    wire = Wire(err(401, "unauthorized"), httpx.Response(200, content=b""))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtServerError):
            await client.health()
        assert client.auth_slot is None  # not "previous": the node never judged that value
    assert wire.auth == [AUTH, AUTH_PREV]


async def test_a_non_telemt_answer_does_not_flip_an_established_preference() -> None:
    wire = Wire(
        err(401, "unauthorized"),  # current rejected
        ok(HEALTH),  # previous accepted: the node still has the old value
        httpx.Response(502, text="bad gateway"),  # a proxy hiccup tells nothing
        ok(HEALTH),
    )
    async with client_for(wire, prev=AUTH_PREV) as client:
        await client.health()
        assert client.auth_slot == "previous"
        with pytest.raises(TelemtServerError):
            await client.health()
        assert client.auth_slot == "previous"
        reply = await client.health()
    assert reply.auth_slot == "previous"
    assert wire.auth == [AUTH, AUTH_PREV, AUTH_PREV, AUTH_PREV]


@pytest.mark.parametrize(
    "response",
    [
        err(400, "bad_request"),
        err(404, "not_found", "User not found"),
        err(409, "user_exists"),
        err(500, "internal_error"),
        err(503, "maestro_unavailable"),
        err(403, "read_only"),
        httpx.Response(500, json={"ok": False, "error": {"message": "no code"}}),
        ok(HEALTH, status=202),
    ],
)
async def test_an_envelope_of_telemt_confirms_the_header_that_got_through(
    response: httpx.Response,
) -> None:
    wire = Wire(response)
    async with client_for(wire, prev=AUTH_PREV) as client:
        with contextlib.suppress(TelemtError):  # the status decides; only the confirmation counts
            await client.health()
        assert client.auth_slot == "current"


async def test_a_503_envelope_of_a_not_ready_node_confirms_the_header() -> None:
    body = {
        "ready": False,
        "status": "not_ready",
        "reason": "admission_closed",
        "admission_open": False,
        "healthy_upstreams": 0,
        "total_upstreams": 1,
    }
    wire = Wire(ok(body, status=503))
    async with client_for(wire, prev=AUTH_PREV) as client:
        assert (await client.ready()).status == 503
        assert client.auth_slot == "current"


async def test_a_403_that_is_not_read_only_is_still_a_rejection_with_or_without_a_code() -> None:
    wire = Wire(httpx.Response(403, text="nope"), httpx.Response(403, text="nope"))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtAuthError) as caught:
            await client.health()
        assert client.auth_slot is None
    assert caught.value.tried_previous is True
    assert wire.auth == [AUTH, AUTH_PREV]


# ---------------------------------------------------------------------------
# counters are Rust u64: nothing larger is a valid answer
# ---------------------------------------------------------------------------

U64 = 2**64 - 1


def test_count_accepts_the_whole_u64_range_and_nothing_beyond() -> None:
    from pydantic import TypeAdapter, ValidationError

    adapter = TypeAdapter(Count)
    assert adapter.validate_python(0) == 0
    assert adapter.validate_python(U64) == U64
    for bad in (U64 + 1, 10**30, -1, True, 1.0, "5"):
        with pytest.raises(ValidationError):
            adapter.validate_python(bad)


@pytest.mark.parametrize(
    "field",
    ["current_connections", "active_unique_ips", "recent_unique_ips", "total_octets"],
)
def test_user_counters_stop_at_u64(field: str) -> None:
    assert getattr(UserInfo.model_validate(user_json(**{field: U64})), field) == U64
    with pytest.raises(ValueError):  # noqa: PT011
        UserInfo.model_validate(user_json(**{field: U64 + 1}))


def test_a_limit_field_stops_at_u64_too() -> None:
    assert UserInfo.model_validate(user_json(data_quota_bytes=U64)).data_quota_bytes == U64
    with pytest.raises(ValueError):  # noqa: PT011
        UserInfo.model_validate(user_json(data_quota_bytes=U64 + 1))


def test_system_info_counters_stop_at_u64() -> None:
    info = {
        "version": "3.5.11",
        "process_started_at_epoch_secs": 1,
        "uptime_seconds": 1.0,
        "config_reload_count": U64,
    }
    assert SystemInfo.model_validate(info).config_reload_count == U64
    with pytest.raises(ValueError):  # noqa: PT011
        SystemInfo.model_validate({**info, "config_reload_count": U64 + 1})


# ---------------------------------------------------------------------------
# the body counts, not the content type
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("content_type", ["text/html", "text/plain", "application/octet-stream"])
async def test_a_valid_envelope_is_accepted_whatever_the_content_type_says(
    content_type: str,
) -> None:
    wire = Wire(httpx.Response(200, headers={"content-type": content_type}, content=ENVELOPE))
    async with client_for(wire) as client:
        assert (await client.health()).data.status == "ok"


@pytest.mark.parametrize("content_type", ["application/json", "application/json; charset=utf-8"])
async def test_json_content_type_does_not_make_html_an_envelope(content_type: str) -> None:
    wire = Wire(httpx.Response(200, headers={"content-type": content_type}, content=b"<html>"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="not JSON"):
            await client.health()
