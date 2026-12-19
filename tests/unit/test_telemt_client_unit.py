"""Unit tests of mtpanel.telemt.client against a scripted transport (no fake server).

They pin the exact wire behaviour: paths, headers, bodies, the status-to-error table, the
``Authorization`` fallback sequence, size/time limits and the rule that nothing secret ever reaches
an exception or a log line. The same client is exercised against the fake telemt in
``tests/integration/test_telemt_client_*.py``.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import traceback
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine
from typing import Any

import httpx
import pytest

from mtpanel.telemt.client import _MAX_ERROR_BODY_PARSE, ClientTimeouts, TelemtClient
from mtpanel.telemt.errors import (
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    TelemtServerError,
    TelemtTransportError,
)
from mtpanel.telemt.models import UserLimits
from tests.unit.test_telemt_support import (
    AUTH,
    AUTH_PREV,
    BASE_URL,
    OTHER_SECRET,
    SECRET,
    Wire,
    client_for,
    err,
    ok,
    tls_link,
    user_json,
)

USER = user_json()
HEALTH = {"status": "ok", "read_only": False}
READY = {
    "ready": True,
    "status": "ready",
    "admission_open": True,
    "healthy_upstreams": 1,
    "total_upstreams": 1,
}
INFO = {
    "version": "3.5.11",
    "process_started_at_epoch_secs": 1790000000,
    "uptime_seconds": 10.0,
    "config_reload_count": 0,
}
SUMMARY = {
    "uptime_seconds": 10.0,
    "connections_total": 1,
    "connections_bad_total": 0,
    "handshake_timeouts_total": 0,
    "configured_users": 1,
}
POSTURE = {
    "api_read_only": False,
    "api_whitelist_enabled": True,
    "api_whitelist_entries": 1,
    "api_auth_header_enabled": True,
    "proxy_protocol_enabled": False,
    "telemetry_core_enabled": True,
    "telemetry_user_enabled": True,
}
CONFIG = {"censorship": {"tls_domain": "tls.example.com", "tls_domains": []}, "general": {}}


def _slot(client: TelemtClient) -> str | None:
    """``client.auth_slot`` through a call, so that mypy does not carry a narrowed type over."""
    return client.auth_slot


def _fresh_user() -> dict[str, Any]:
    return copy.deepcopy(USER)


# ---------------------------------------------------------------------------
# construction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "normalised"),
    [
        ("http://node-a.test:9091", "http://node-a.test:9091"),
        ("http://node-a.test:9091/", "http://node-a.test:9091"),
        ("http://node-a.test", "http://node-a.test"),
        ("https://node-a.test:8443", "https://node-a.test:8443"),
        ("http://10.99.0.2:9091", "http://10.99.0.2:9091"),
        ("http://[fd00::2]:9091", "http://[fd00::2]:9091"),
        ("http://[fd00::2]", "http://[fd00::2]"),
        ("HTTP://Node-A.test:9091", "http://node-a.test:9091"),
    ],
)
def test_base_url_is_normalised(given: str, normalised: str) -> None:
    assert TelemtClient(given, AUTH).base_url == normalised


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "node-a.test:9091",
        "ftp://node-a.test",
        "file:///etc/passwd",
        "http://",
        "http:///v1",
        "http://user:pass@node-a.test:9091",
        "http://user@node-a.test:9091",
        "http://node-a.test:9091/v1",
        "http://node-a.test:9091/api/",
        "http://node-a.test:9091?x=1",
        "http://node-a.test:9091#frag",
        "http://node-a.test:99999",
        "http://node-a.test:abc",
    ],
)
def test_base_url_is_validated(bad: str) -> None:
    with pytest.raises(ValueError, match="base_url"):
        TelemtClient(bad, AUTH)


def test_base_url_error_does_not_echo_credentials() -> None:
    with pytest.raises(ValueError, match="credentials") as caught:
        TelemtClient(f"http://admin:{AUTH}@node-a.test:9091", AUTH)
    assert AUTH not in str(caught.value)


@pytest.mark.parametrize("bad", ["a\nb", "a\rb", "a\x00b", "tab\there", "é", "a\x7fb"])
def test_auth_header_values_with_control_or_non_ascii_chars_are_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="auth_header") as caught:
        TelemtClient(BASE_URL, bad)
    assert bad not in str(caught.value)
    with pytest.raises(ValueError, match="auth_header_prev"):
        TelemtClient(BASE_URL, AUTH, auth_header_prev=bad)


@pytest.mark.parametrize("value", ["Bearer abc", "a b c", "x" * 500, "~!@#$%^&*()"])
def test_ordinary_auth_header_values_are_accepted(value: str) -> None:
    assert TelemtClient(BASE_URL, value).base_url == BASE_URL


def test_previous_header_requires_a_current_one() -> None:
    with pytest.raises(ValueError, match="requires auth_header"):
        TelemtClient(BASE_URL, None, auth_header_prev=AUTH_PREV)
    with pytest.raises(ValueError, match="requires auth_header"):
        TelemtClient(BASE_URL, "", auth_header_prev=AUTH_PREV)


@pytest.mark.parametrize("bad", [0, -1, True])
def test_max_response_bytes_must_be_positive(bad: int) -> None:
    with pytest.raises(ValueError, match="max_response_bytes"):
        TelemtClient(BASE_URL, AUTH, max_response_bytes=bad)


@pytest.mark.parametrize("field", ["connect", "read", "write", "pool", "total"])
@pytest.mark.parametrize("bad", [0, -1.0, True, "5", None])
def test_timeouts_must_be_positive_numbers(field: str, bad: object) -> None:
    with pytest.raises(ValueError, match=field):
        ClientTimeouts(**{field: bad})  # type: ignore[arg-type]


def test_default_timeouts_are_the_design_values() -> None:
    timeouts = ClientTimeouts()
    assert (timeouts.connect, timeouts.read) == (5.0, 15.0)
    assert timeouts.total == 30.0
    http_timeout = TelemtClient(BASE_URL, AUTH)._http.timeout
    assert (http_timeout.connect, http_timeout.read) == (5.0, 15.0)
    assert (http_timeout.write, http_timeout.pool) == (15.0, 5.0)


def test_the_http_client_never_follows_redirects_nor_reads_the_environment() -> None:
    client = TelemtClient(BASE_URL, AUTH)
    assert client._http.follow_redirects is False
    assert client._http.trust_env is False


def test_repr_hides_the_credentials() -> None:
    client = TelemtClient(BASE_URL, AUTH, auth_header_prev=AUTH_PREV)
    text = repr(client)
    assert text == f"TelemtClient(base_url={BASE_URL!r})"
    assert AUTH not in text
    assert AUTH_PREV not in text
    assert AUTH not in str(client)


async def test_context_manager_returns_the_client_and_closes_it() -> None:
    wire = Wire(ok(HEALTH))
    client = client_for(wire)
    async with client as entered:
        assert entered is client
        await entered.health()
    assert client._http.is_closed


# ---------------------------------------------------------------------------
# requests on the wire
# ---------------------------------------------------------------------------

CALLS: list[tuple[str, Callable[[TelemtClient], Awaitable[object]], str, str, Any, Any]] = [
    ("users", lambda c: c.users(), "GET", "/v1/users", [USER], None),
    ("user", lambda c: c.user("alice"), "GET", "/v1/users/alice", USER, None),
    (
        "create_user",
        lambda c: c.create_user("alice", SECRET),
        "POST",
        "/v1/users",
        {"user": USER, "secret": SECRET},
        {"username": "alice", "secret": SECRET, "enabled": True},
    ),
    (
        "patch_user",
        lambda c: c.patch_user("alice", {"enabled": False, "max_unique_ips": None}),
        "PATCH",
        "/v1/users/alice",
        USER,
        {"enabled": False, "max_unique_ips": None},
    ),
    ("enable_user", lambda c: c.enable_user("alice"), "POST", "/v1/users/alice/enable", USER, None),
    (
        "disable_user",
        lambda c: c.disable_user("alice"),
        "POST",
        "/v1/users/alice/disable",
        USER,
        None,
    ),
    (
        "delete_user",
        lambda c: c.delete_user("alice"),
        "DELETE",
        "/v1/users/alice",
        {"username": "alice", "in_runtime": False},
        None,
    ),
    (
        "active_ips",
        lambda c: c.active_ips(),
        "GET",
        "/v1/stats/users/active-ips",
        [{"username": "alice", "active_ips": ["203.0.113.5"]}],
        None,
    ),
    ("health", lambda c: c.health(), "GET", "/v1/health", HEALTH, None),
    ("ready", lambda c: c.ready(), "GET", "/v1/health/ready", READY, None),
    ("system_info", lambda c: c.system_info(), "GET", "/v1/system/info", INFO, None),
    ("stats_summary", lambda c: c.stats_summary(), "GET", "/v1/stats/summary", SUMMARY, None),
    ("config_domains", lambda c: c.config_domains(), "GET", "/v1/config", CONFIG, None),
    (
        "security_posture",
        lambda c: c.security_posture(),
        "GET",
        "/v1/security/posture",
        POSTURE,
        None,
    ),
]


@pytest.mark.parametrize(
    ("call", "method", "path", "data", "body"),
    [case[1:] for case in CALLS],
    ids=[case[0] for case in CALLS],
)
async def test_every_method_hits_its_endpoint(
    call: Callable[[TelemtClient], Awaitable[object]],
    method: str,
    path: str,
    data: Any,
    body: Any,
) -> None:
    wire = Wire(ok(data, revision="rev-xyz"))
    async with client_for(wire) as client:
        result = await call(client)
    assert wire.calls == [(method, path)]
    request = wire.requests[0]
    assert str(request.url) == BASE_URL + path
    assert request.headers["authorization"] == AUTH
    assert request.headers["accept"] == "application/json"
    assert request.headers["connection"] == "close"
    assert request.headers["user-agent"] == "mtpanel-telemt-client"
    assert "cookie" not in request.headers
    if body is None:
        assert request.content == b""
        assert "content-type" not in request.headers
    else:
        assert wire.body() == body
        assert request.headers["content-type"] == "application/json"
    assert getattr(result, "revision", None) == "rev-xyz"
    assert getattr(result, "status", None) == 200


async def test_no_authorization_header_when_the_node_has_none() -> None:
    for auth in (None, ""):
        wire = Wire(ok(HEALTH))
        async with client_for(wire, auth=auth) as client:
            await client.health()
        assert "authorization" not in wire.requests[0].headers


async def test_create_payload_is_complete_and_expiration_is_sent_as_z() -> None:
    wire = Wire(ok({"user": USER, "secret": SECRET}, status=201))
    async with client_for(wire) as client:
        await client.create_user(
            "alice",
            SECRET,
            enabled=False,
            expiration="2026-10-17T23:59:00+03:00",
            limits=UserLimits(max_tcp_conns=16, max_unique_ips=2),
        )
    assert wire.body() == {
        "username": "alice",
        "secret": SECRET,
        "enabled": False,
        "expiration_rfc3339": "2026-10-17T20:59:00Z",
        "max_tcp_conns": 16,
        "max_unique_ips": 2,
    }


async def test_patch_converts_an_epoch_expiration_and_keeps_null() -> None:
    wire = Wire(ok(USER), ok(USER))
    async with client_for(wire) as client:
        await client.patch_user("alice", {"expiration_rfc3339": 1792270740})
        await client.patch_user("alice", {"expiration_rfc3339": None, "secret": SECRET})
    assert wire.body(0) == {"expiration_rfc3339": "2026-10-17T20:59:00Z"}
    assert wire.body(1) == {"expiration_rfc3339": None, "secret": SECRET}


async def test_an_empty_patch_is_sent_as_an_empty_object() -> None:
    wire = Wire(ok(USER))
    async with client_for(wire) as client:
        await client.patch_user("alice", {})
    assert wire.body() == {}


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.user(".."),
        lambda c: c.user("a/b"),
        lambda c: c.user(""),
        lambda c: c.patch_user("a b", {}),
        lambda c: c.patch_user("alice", {"nope": 1}),
        lambda c: c.patch_user("alice", {"enabled": "no"}),
        lambda c: c.patch_user("alice", {"secret": "short"}),
        lambda c: c.enable_user("."),
        lambda c: c.disable_user("x/../y"),
        lambda c: c.delete_user("a?b"),
        lambda c: c.create_user("alice", "tooshort"),
        lambda c: c.create_user("../etc", SECRET),
        lambda c: c.create_user("alice", SECRET, expiration="whenever"),
        lambda c: c.create_user("alice", SECRET, limits=UserLimits(max_tcp_conns=-1)),
    ],
)
async def test_bad_arguments_fail_before_any_request(
    call: Callable[[TelemtClient], Awaitable[object]],
) -> None:
    wire = Wire()
    async with client_for(wire) as client:
        with pytest.raises(ValueError):  # noqa: PT011  (several messages, all client-side)
            await call(client)
    assert wire.requests == []


async def test_user_names_with_dots_and_dashes_are_fine_in_paths() -> None:
    wire = Wire(ok(USER), ok(USER))
    async with client_for(wire) as client:
        await client.user("a.b-c_d")
        await client.user("...")
    assert wire.calls == [("GET", "/v1/users/a.b-c_d"), ("GET", "/v1/users/...")]


# ---------------------------------------------------------------------------
# status -> error table (design 5.4)
# ---------------------------------------------------------------------------

STATUS_TABLE: list[tuple[str, httpx.Response, type[TelemtError], str | None]] = [
    ("401", err(401, "unauthorized"), TelemtAuthError, "unauthorized"),
    ("403 forbidden", err(403, "forbidden"), TelemtAuthError, "forbidden"),
    ("403 read_only", err(403, "read_only"), TelemtAuthError, "read_only"),
    ("403 no envelope", httpx.Response(403, text="Forbidden"), TelemtAuthError, None),
    ("400", err(400, "bad_request"), TelemtBadRequest, "bad_request"),
    ("405", err(405, "method_not_allowed"), TelemtBadRequest, "method_not_allowed"),
    ("413", err(413, "payload_too_large"), TelemtBadRequest, "payload_too_large"),
    ("422", httpx.Response(422, text="x"), TelemtBadRequest, None),
    ("404 user", err(404, "not_found", "User not found"), TelemtNotFound, "not_found"),
    ("404 route", err(404, "not_found", "Route not found"), TelemtNotFound, "not_found"),
    ("404 html", httpx.Response(404, text="<html>nope</html>"), TelemtNotFound, None),
    ("409 user_exists", err(409, "user_exists"), TelemtConflict, "user_exists"),
    ("409 last_user", err(409, "last_user_forbidden"), TelemtConflict, "last_user_forbidden"),
    ("409 revision", err(409, "revision_conflict"), TelemtConflict, "revision_conflict"),
    (
        "409 not atomic",
        err(409, "config_patch_not_atomic"),
        TelemtConflict,
        "config_patch_not_atomic",
    ),
    ("409 no code", httpx.Response(409, text="x"), TelemtConflict, None),
    ("409 reload", err(409, "reload_in_progress"), TelemtServerError, "reload_in_progress"),
    ("408", httpx.Response(408, text="x"), TelemtServerError, None),
    ("425", httpx.Response(425, text="x"), TelemtServerError, None),
    ("429", httpx.Response(429, text="x"), TelemtServerError, None),
    ("500", err(500, "internal_error"), TelemtServerError, "internal_error"),
    ("502 html", httpx.Response(502, text="<h1>Bad Gateway</h1>"), TelemtServerError, None),
    ("503", err(503, "maestro_unavailable"), TelemtServerError, "maestro_unavailable"),
    (
        "503 shutting down",
        err(503, "control_plane_shutting_down"),
        TelemtServerError,
        "control_plane_shutting_down",
    ),
    ("504", httpx.Response(504), TelemtServerError, None),
    ("301", httpx.Response(301, headers={"location": "http://x/"}), TelemtServerError, None),
    ("302", httpx.Response(302, headers={"location": "http://x/"}), TelemtServerError, None),
    ("204", httpx.Response(204), TelemtServerError, None),
    ("206", httpx.Response(206, text="x"), TelemtServerError, None),
]


@pytest.mark.parametrize(
    ("response", "cls", "code"),
    [case[1:] for case in STATUS_TABLE],
    ids=[case[0] for case in STATUS_TABLE],
)
async def test_status_to_error_class(
    response: httpx.Response, cls: type[TelemtError], code: str | None
) -> None:
    wire = Wire(response)
    async with client_for(wire) as client:
        with pytest.raises(TelemtError) as caught:
            await client.health()
    error = caught.value
    assert type(error) is cls
    assert error.status == response.status_code
    assert error.code == code
    assert error.endpoint == "GET /v1/health"
    assert len(wire.requests) == 1  # no hidden retry


async def test_not_found_remembers_whether_the_route_or_the_user_was_unknown() -> None:
    wire = Wire(err(404, "not_found", "Route not found"), err(404, "not_found", "User not found"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtNotFound) as route:
            await client.health()
        with pytest.raises(TelemtNotFound) as user:
            await client.health()
    assert route.value.route is True
    assert route.value.is_missing_user is False
    assert user.value.route is False
    assert user.value.is_missing_user is True


async def test_auth_error_of_a_single_header_did_not_try_a_previous_one() -> None:
    wire = Wire(err(401, "unauthorized"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtAuthError) as caught:
            await client.health()
    assert caught.value.tried_previous is False


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b'{"ok":false,"error":"oops"}', None),
        (b'{"ok":false,"error":null}', None),
        (b'{"ok":false,"error":[]}', None),
        (b'{"ok":false}', None),
        (b'{"ok":true,"error":{"code":"user_exists","message":"m"}}', None),
        (b'{"error":{"code":"user_exists","message":"m"}}', None),
        (b'{"ok":false,"error":{"code":5,"message":"m"}}', None),
        (b'{"ok":false,"error":{"message":"m"}}', None),
        (b'{"ok":false,"error":{"code":"user_exists"}}', "user_exists"),
        (b'["ok",false]', None),
        (b"not json", None),
    ],
)
async def test_an_error_body_that_is_not_telemts_envelope_has_no_code(
    body: bytes, code: str | None
) -> None:
    wire = Wire(httpx.Response(409, content=body))
    async with client_for(wire) as client:
        with pytest.raises(TelemtConflict) as caught:
            await client.health()
    assert caught.value.code == code


async def test_only_a_reasonably_sized_error_body_is_parsed_for_its_code() -> None:
    limit = _MAX_ERROR_BODY_PARSE
    base = b'{"ok":false,"error":{"code":"internal_error","message":"m"}}'
    exact = base + b" " * (limit - len(base))
    over = exact + b" "
    assert (len(exact), len(over)) == (limit, limit + 1)
    wire = Wire(httpx.Response(500, content=exact), httpx.Response(500, content=over))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as parsed:
            await client.health()
        with pytest.raises(TelemtServerError) as skipped:
            await client.health()
    assert parsed.value.code == "internal_error"
    assert skipped.value.code is None


async def test_unknown_or_malicious_error_codes_are_dropped() -> None:
    for code in ("Has Spaces", "x" * 80, "UPPER", "1st", "a-b", SECRET + "x"):
        wire = Wire(err(500, code))
        async with client_for(wire) as client:
            with pytest.raises(TelemtServerError) as caught:
                await client.health()
        assert caught.value.code is None or caught.value.code == code
        if caught.value.code is not None:
            assert code.islower()
    wire = Wire(err(500, "x" * 64))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert caught.value.code == "x" * 64


# ---------------------------------------------------------------------------
# nothing from the body reaches an error
# ---------------------------------------------------------------------------

LEAKY = f"leak {SECRET} {OTHER_SECRET} {tls_link()} {AUTH} {AUTH_PREV}"


def _all_text(error: BaseException) -> str:
    parts = [
        str(error),
        repr(error),
        repr(error.args),
        repr(vars(error)),
        "".join(traceback.format_exception(error)),
    ]
    return "\n".join(parts)


@pytest.mark.parametrize(
    "response",
    [
        err(400, "bad_request", LEAKY),
        err(401, "unauthorized", LEAKY),
        err(404, "not_found", LEAKY),
        err(409, "user_exists", LEAKY),
        err(500, "internal_error", LEAKY),
        httpx.Response(500, text=LEAKY),
        httpx.Response(502, json={"detail": LEAKY}),
        httpx.Response(200, text=LEAKY),
        httpx.Response(200, json={"ok": True, "data": {"x": LEAKY}}),
        httpx.Response(200, json={"ok": False, "error": {"code": "c", "message": LEAKY}}),
        httpx.Response(200, json=[LEAKY]),
    ],
)
async def test_response_bodies_never_appear_in_errors(response: httpx.Response) -> None:
    wire = Wire(response)
    async with client_for(wire, prev=AUTH_PREV) as client:
        wire.queue.append(response)  # the previous header may be tried after a 401
        with pytest.raises(TelemtError) as caught:
            await client.health()
    text = _all_text(caught.value)
    for fragment in (SECRET, OTHER_SECRET, "tg://proxy", AUTH, AUTH_PREV, "leak "):
        assert fragment not in text


async def test_request_payloads_never_appear_in_errors() -> None:
    wire = Wire(err(409, "user_exists"), err(500, "internal_error"), err(400, "bad_request"))
    async with client_for(wire) as client:
        errors: list[BaseException] = []
        calls: tuple[Callable[[], Awaitable[object]], ...] = (
            lambda: client.create_user("alice", SECRET),
            lambda: client.patch_user("alice", {"secret": OTHER_SECRET}),
            lambda: client.create_user(
                "alice", SECRET, limits=UserLimits(user_ad_tag=OTHER_SECRET)
            ),
        )
        for call in calls:
            with pytest.raises(TelemtError) as caught:
                await call()
            errors.append(caught.value)
    for error in errors:
        text = _all_text(error)
        assert SECRET not in text
        assert OTHER_SECRET not in text
        assert AUTH not in text


# ---------------------------------------------------------------------------
# malformed successes
# ---------------------------------------------------------------------------

BAD_SUCCESSES: list[tuple[str, httpx.Response, str]] = [
    ("empty body", httpx.Response(200, content=b""), "not JSON"),
    ("html", httpx.Response(200, text="<html></html>"), "not JSON"),
    ("truncated json", httpx.Response(200, content=b'{"ok":true,"data":{"sta'), "not JSON"),
    ("invalid utf-8", httpx.Response(200, content=b"\xff\xfe{"), "not JSON"),
    ("deeply nested", httpx.Response(200, content=b"[" * 200000), "not JSON"),
    ("a list", httpx.Response(200, json=[1, 2]), "not an envelope"),
    ("a string", httpx.Response(200, json="ok"), "not an envelope"),
    ("null", httpx.Response(200, content=b"null"), "not an envelope"),
    ("no revision", httpx.Response(200, json={"ok": True, "data": HEALTH}), "not an envelope"),
    (
        "revision not a string",
        httpx.Response(200, json={"ok": True, "data": HEALTH, "revision": 5}),
        "not an envelope",
    ),
    (
        "revision null",
        httpx.Response(200, json={"ok": True, "data": HEALTH, "revision": None}),
        "not an envelope",
    ),
    ("no data", httpx.Response(200, json={"ok": True, "revision": "r"}), "not an envelope"),
    (
        "ok is a string",
        httpx.Response(200, json={"ok": "true", "data": HEALTH, "revision": "r"}),
        "not an envelope",
    ),
    (
        "ok missing",
        httpx.Response(200, json={"data": HEALTH, "revision": "r"}),
        "not an envelope",
    ),
]


@pytest.mark.parametrize(
    ("response", "reason"),
    [case[1:] for case in BAD_SUCCESSES],
    ids=[case[0] for case in BAD_SUCCESSES],
)
async def test_a_malformed_200_is_a_server_error(response: httpx.Response, reason: str) -> None:
    wire = Wire(response)
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert reason in str(caught.value)
    assert caught.value.status == 200
    assert caught.value.endpoint == "GET /v1/health"
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None


async def test_an_error_envelope_with_a_success_status_is_an_error_with_its_code() -> None:
    wire = Wire(httpx.Response(200, json={"ok": False, "error": {"code": "weird", "message": "m"}}))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert caught.value.code == "weird"
    assert caught.value.status == 200


@pytest.mark.parametrize("status", [201, 202])
async def test_a_201_or_202_error_envelope_is_still_an_error(status: int) -> None:
    wire = Wire(err(status, "weird"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert caught.value.status == status


async def test_a_schema_mismatch_names_the_field_but_not_the_value() -> None:
    bad = _fresh_user()
    bad["total_octets"] = SECRET  # wrong type, and a value that must not be echoed
    wire = Wire(ok([bad]))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.users()
    text = _all_text(caught.value)
    assert "invalid response" in text
    assert "0.total_octets" in text
    assert SECRET not in text
    assert "tg://proxy" not in text
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None
    assert caught.value.status == 200


async def test_the_summary_lists_at_most_five_problems() -> None:
    users = []
    for i in range(8):
        user = _fresh_user()
        user["username"] = f"u{i}"
        del user["enabled"]
        users.append(user)
    wire = Wire(ok(users))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.users()
    text = str(caught.value)
    assert text.count("enabled: missing") == 5
    assert "+3 more" in text


async def test_duplicate_user_names_in_a_listing_are_refused() -> None:
    wire = Wire(ok([_fresh_user(), _fresh_user()]))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="duplicate user names"):
            await client.users()


async def test_an_empty_listing_is_fine() -> None:
    wire = Wire(ok([]))
    async with client_for(wire) as client:
        reply = await client.users()
    assert reply.data == ()


async def test_listing_must_be_a_list() -> None:
    wire = Wire(ok({"alice": USER}))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="invalid response"):
            await client.users()


async def test_create_answer_without_a_user_is_refused() -> None:
    wire = Wire(ok({"secret": SECRET}, status=201))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="missing 'user'"):
            await client.create_user("alice", SECRET)


@pytest.mark.parametrize("data", [[], "x", None, 5])
async def test_create_answer_that_is_not_an_object_is_refused(data: object) -> None:
    wire = Wire(ok(data, status=201))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="missing 'user'"):
            await client.create_user("alice", SECRET)


async def test_create_answer_with_a_different_secret_is_refused_without_echoing_it() -> None:
    wire = Wire(ok({"user": USER, "secret": OTHER_SECRET}, status=201))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="different secret") as caught:
            await client.create_user("alice", SECRET)
    text = _all_text(caught.value)
    assert SECRET not in text
    assert OTHER_SECRET not in text


@pytest.mark.parametrize("echo", [SECRET, SECRET.upper(), None])
async def test_create_answer_secret_is_compared_case_insensitively_or_absent(
    echo: str | None,
) -> None:
    data: dict[str, Any] = {"user": USER}
    if echo is not None:
        data["secret"] = echo
    wire = Wire(ok(data, status=201))
    async with client_for(wire) as client:
        reply = await client.create_user("alice", SECRET)
    assert reply.data.username == "alice"
    assert not hasattr(reply.data, "secret")


async def test_active_ips_answer_must_be_a_list() -> None:
    wire = Wire(ok({"alice": ["1.2.3.4"]}))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="invalid response"):
            await client.active_ips()


async def test_active_ips_with_a_bad_address_is_refused() -> None:
    wire = Wire(ok([{"username": "alice", "active_ips": ["not-an-ip"]}]))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="invalid response"):
            await client.active_ips()


async def test_active_ips_empty_and_lookup() -> None:
    wire = Wire(ok([]), ok([{"username": "alice", "active_ips": ["203.0.113.5", "::1"]}]))
    async with client_for(wire) as client:
        assert (await client.active_ips()).data.by_user() == {}
        reply = await client.active_ips()
    assert reply.data.by_user() == {"alice": ("203.0.113.5", "::1")}


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({}, "telemt GET /v1/config: invalid response (missing 'censorship')"),
        ({"general": {}}, "telemt GET /v1/config: invalid response (missing 'censorship')"),
        ([], "telemt GET /v1/config: invalid response (missing 'censorship')"),
        (
            {"censorship": None},
            "telemt GET /v1/config: invalid response (censorship is not an object)",
        ),
        (
            {"censorship": "x"},
            "telemt GET /v1/config: invalid response (censorship is not an object)",
        ),
        (
            {"censorship": []},
            "telemt GET /v1/config: invalid response (censorship is not an object)",
        ),
    ],
)
async def test_config_without_a_censorship_object_is_refused(data: object, message: str) -> None:
    wire = Wire(ok(data))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as refused:
            await client.config_domains()
    assert str(refused.value) == message
    assert refused.value.status == 200
    assert refused.value.endpoint == "GET /v1/config"


async def test_config_domains_keeps_only_the_domains() -> None:
    config = {
        "censorship": {"tls_domain": "a.example", "tls_domains": ["b.example"], "mask": True},
        "upstreams": [{"type": "socks5", "password": "fake-upstream-password"}],
    }
    wire = Wire(ok(config, revision="rev-9"))
    async with client_for(wire) as client:
        reply = await client.config_domains()
    assert reply.data.all_domains == ("a.example", "b.example")
    assert reply.revision == "rev-9"
    assert "fake-upstream-password" not in repr(reply)
    assert not hasattr(reply.data, "upstreams")


async def test_config_domains_with_wrong_types_is_refused() -> None:
    wire = Wire(ok({"censorship": {"tls_domain": 5}}))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match=r"censorship\.tls_domain: string_type"):
            await client.config_domains()


# ---------------------------------------------------------------------------
# 202, 503, 404 as data
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("call", "data"),
    [
        (lambda c: c.create_user("alice", SECRET), {"user": USER, "secret": SECRET}),
        (lambda c: c.patch_user("alice", {"enabled": True}), USER),
        (lambda c: c.enable_user("alice"), USER),
        (lambda c: c.disable_user("alice"), USER),
        (lambda c: c.delete_user("alice"), {"username": "alice", "in_runtime": True}),
    ],
    ids=["create", "patch", "enable", "disable", "delete"],
)
async def test_http_202_is_a_success_flagged_as_runtime_pending(
    call: Callable[[TelemtClient], Awaitable[Any]], data: Any
) -> None:
    wire = Wire(ok(data, status=202, revision="rev-202"))
    async with client_for(wire) as client:
        reply = await call(client)
    assert reply.status == 202
    assert reply.runtime_pending is True
    assert reply.revision == "rev-202"


async def test_http_200_and_201_are_not_pending() -> None:
    wire = Wire(ok({"user": USER, "secret": SECRET}, status=201), ok(USER, status=200))
    async with client_for(wire) as client:
        created = await client.create_user("alice", SECRET)
        patched = await client.patch_user("alice", {"enabled": True})
    assert (created.status, created.runtime_pending) == (201, False)
    assert (patched.status, patched.runtime_pending) == (200, False)


async def test_a_not_ready_node_answers_503_with_data_not_an_error() -> None:
    body = {
        "ready": False,
        "status": "not_ready",
        "reason": "admission_closed",
        "admission_open": False,
        "healthy_upstreams": 0,
        "total_upstreams": 1,
    }
    wire = Wire(ok(body, status=503, revision="rev-3"))
    async with client_for(wire) as client:
        reply = await client.ready()
    assert reply.status == 503
    assert reply.data.ready is False
    assert reply.data.reason == "admission_closed"
    assert reply.revision == "rev-3"
    assert reply.runtime_pending is False


async def test_ready_503_with_an_error_envelope_is_a_server_error() -> None:
    wire = Wire(err(503, "api_disabled"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.ready()
    assert caught.value.code == "api_disabled"
    assert caught.value.status == 503


async def test_only_ready_accepts_503() -> None:
    wire = Wire(ok(HEALTH, status=503), ok([USER], status=503))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError):
            await client.health()
        with pytest.raises(TelemtServerError):
            await client.users()


async def test_ready_rejects_other_unexpected_statuses() -> None:
    wire = Wire(ok(READY, status=504), ok(READY, status=204))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError):
            await client.ready()
        with pytest.raises(TelemtServerError):
            await client.ready()


async def test_user_returns_none_for_an_unknown_user_only() -> None:
    wire = Wire(
        err(404, "not_found", "User not found"),
        err(404, "not_found", "Route not found"),
        httpx.Response(404, text="<html>"),
        err(404, "not_found", "whatever else"),
    )
    async with client_for(wire) as client:
        assert await client.user("alice") is None
        with pytest.raises(TelemtNotFound) as route:
            await client.user("alice")
        with pytest.raises(TelemtNotFound):
            await client.user("alice")
        assert await client.user("alice") is None  # any other envelope 404 is "no such user"
    assert route.value.route is True


async def test_user_returns_the_reply_for_a_known_user() -> None:
    wire = Wire(ok(USER, revision="rev-u"))
    async with client_for(wire) as client:
        reply = await client.user("alice")
    assert reply is not None
    assert reply.data.username == "alice"
    assert reply.revision == "rev-u"


async def test_delete_returns_none_for_an_unknown_user_and_raises_otherwise() -> None:
    wire = Wire(
        err(404, "not_found", "User not found"),
        err(404, "not_found", "Route not found"),
        err(409, "last_user_forbidden"),
        err(500, "internal_error"),
    )
    async with client_for(wire) as client:
        assert await client.delete_user("alice") is None
        with pytest.raises(TelemtNotFound):
            await client.delete_user("alice")
        with pytest.raises(TelemtConflict) as conflict:
            await client.delete_user("alice")
        with pytest.raises(TelemtServerError):
            await client.delete_user("alice")
    assert conflict.value.last_user_forbidden


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.patch_user("alice", {"enabled": True}),
        lambda c: c.enable_user("alice"),
        lambda c: c.disable_user("alice"),
    ],
)
async def test_a_missing_user_on_a_mutation_is_an_error_not_none(
    call: Callable[[TelemtClient], Awaitable[object]],
) -> None:
    wire = Wire(err(404, "not_found", "User not found"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtNotFound) as caught:
            await call(client)
    assert caught.value.is_missing_user


async def test_create_conflict_exposes_user_exists() -> None:
    wire = Wire(err(409, "user_exists"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtConflict) as caught:
            await client.create_user("alice", SECRET)
    assert caught.value.user_exists
    assert caught.value.endpoint == "POST /v1/users"


# ---------------------------------------------------------------------------
# Authorization fallback (design 5.3: api_auth / api_auth_prev)
# ---------------------------------------------------------------------------


async def test_the_previous_header_is_tried_once_after_a_401() -> None:
    wire = Wire(err(401, "unauthorized"), ok(HEALTH))
    async with client_for(wire, prev=AUTH_PREV) as client:
        assert client.auth_slot is None
        reply = await client.health()
    assert wire.auth == [AUTH, AUTH_PREV]
    assert reply.auth_slot == "previous"
    assert client.auth_slot == "previous"


async def test_after_a_fallback_the_working_header_goes_first() -> None:
    wire = Wire(err(401, "unauthorized"), ok(HEALTH), ok(HEALTH), ok(HEALTH))
    async with client_for(wire, prev=AUTH_PREV) as client:
        await client.health()
        await client.health()
        third = await client.health()
    assert wire.auth == [AUTH, AUTH_PREV, AUTH_PREV, AUTH_PREV]
    assert third.auth_slot == "previous"


async def test_when_the_node_switches_to_the_new_header_the_order_flips_back() -> None:
    wire = Wire(
        err(401, "unauthorized"),  # current rejected
        ok(HEALTH),  # previous accepted
        err(401, "unauthorized"),  # node restarted with the new value: previous rejected
        ok(HEALTH),  # current accepted
        ok(HEALTH),
    )
    async with client_for(wire, prev=AUTH_PREV) as client:
        await client.health()
        assert _slot(client) == "previous"
        reply = await client.health()
        assert reply.auth_slot == "current"
        assert _slot(client) == "current"
        await client.health()
    assert wire.auth == [AUTH, AUTH_PREV, AUTH_PREV, AUTH, AUTH]


async def test_both_headers_rejected_is_an_auth_error_after_exactly_two_requests() -> None:
    wire = Wire(err(401, "unauthorized"), err(401, "unauthorized"))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtAuthError) as caught:
            await client.health()
    assert wire.auth == [AUTH, AUTH_PREV]
    assert caught.value.tried_previous is True
    assert caught.value.status == 401
    assert client.auth_slot is None  # nothing was accepted


async def test_a_rejection_does_not_forget_what_worked_before() -> None:
    wire = Wire(ok(HEALTH), err(401, "unauthorized"), err(401, "unauthorized"))
    async with client_for(wire, prev=AUTH_PREV) as client:
        await client.health()
        with pytest.raises(TelemtAuthError):
            await client.health()
    assert client.auth_slot == "current"


async def test_the_last_status_wins_when_both_are_rejected() -> None:
    wire = Wire(err(401, "unauthorized"), err(403, "forbidden"))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtAuthError) as caught:
            await client.health()
    assert (caught.value.status, caught.value.code) == (403, "forbidden")


async def test_without_a_previous_header_a_401_is_final() -> None:
    wire = Wire(err(401, "unauthorized"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtAuthError):
            await client.health()
    assert wire.auth == [AUTH]
    assert client.auth_slot is None


async def test_an_identical_previous_header_is_not_tried_again() -> None:
    wire = Wire(err(401, "unauthorized"))
    async with client_for(wire, prev=AUTH) as client:
        with pytest.raises(TelemtAuthError) as caught:
            await client.health()
    assert wire.auth == [AUTH]
    assert caught.value.tried_previous is False


async def test_a_403_forbidden_also_triggers_the_fallback() -> None:
    wire = Wire(err(403, "forbidden"), ok(HEALTH))
    async with client_for(wire, prev=AUTH_PREV) as client:
        reply = await client.health()
    assert wire.auth == [AUTH, AUTH_PREV]
    assert reply.auth_slot == "previous"


async def test_a_403_without_an_envelope_triggers_the_fallback() -> None:
    wire = Wire(httpx.Response(403, text="nope"), ok(HEALTH))
    async with client_for(wire, prev=AUTH_PREV) as client:
        await client.health()
    assert wire.auth == [AUTH, AUTH_PREV]


async def test_read_only_403_is_not_an_auth_rejection_and_confirms_the_header() -> None:
    wire = Wire(err(403, "read_only"))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtAuthError) as caught:
            await client.patch_user("alice", {"enabled": False})
    assert wire.auth == [AUTH]  # telemt authenticates before read_only: nothing to retry
    assert caught.value.code == "read_only"
    assert caught.value.tried_previous is False
    assert client.auth_slot == "current"


@pytest.mark.parametrize(
    "response",
    [
        err(404, "not_found", "User not found"),
        err(409, "user_exists"),
        err(400, "bad_request"),
        err(500, "internal_error"),
        err(503, "maestro_unavailable"),
        ok(HEALTH, status=202),
    ],
)
async def test_any_post_authentication_answer_confirms_the_header(response: httpx.Response) -> None:
    wire = Wire(response)
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtError) if response.status_code >= 300 else _nothing():
            await client.health()
    assert wire.auth == [AUTH]
    assert client.auth_slot == "current"


class _nothing:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *exc: object) -> None:
        return None


async def test_a_transport_failure_does_not_trigger_the_fallback_nor_touch_the_state() -> None:
    wire = Wire(httpx.ConnectError("down"), ok(HEALTH))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtTransportError):
            await client.health()
        assert client.auth_slot is None
        await client.health()
    assert wire.auth == [AUTH, AUTH]


async def test_a_transport_failure_on_the_second_attempt_is_reported_as_transport() -> None:
    wire = Wire(err(401, "unauthorized"), httpx.ReadTimeout("slow"))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtTransportError):
            await client.health()
    assert wire.auth == [AUTH, AUTH_PREV]


async def test_a_mutation_is_repeated_unchanged_with_the_other_header() -> None:
    wire = Wire(err(401, "unauthorized"), ok(USER))
    async with client_for(wire, prev=AUTH_PREV) as client:
        await client.patch_user("alice", {"secret": SECRET, "enabled": True})
    assert wire.calls == [("PATCH", "/v1/users/alice")] * 2
    assert wire.auth == [AUTH, AUTH_PREV]
    assert wire.requests[0].content == wire.requests[1].content


async def test_a_response_error_after_the_fallback_names_the_endpoint_not_the_headers() -> None:
    wire = Wire(err(401, "unauthorized"), err(500, "internal_error"))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    text = _all_text(caught.value)
    assert AUTH not in text
    assert AUTH_PREV not in text
    assert client.auth_slot == "previous"


async def test_the_fallback_works_when_the_current_header_is_the_one_that_was_preferred() -> None:
    wire = Wire(ok(HEALTH), ok(HEALTH))
    async with client_for(wire, prev=AUTH_PREV) as client:
        await client.health()
        reply = await client.health()
    assert wire.auth == [AUTH, AUTH]
    assert reply.auth_slot == "current"


async def test_the_previous_header_warning_is_logged_once_per_transition(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    wire = Wire(err(401, "unauthorized"), ok(HEALTH), ok(HEALTH))
    async with client_for(wire, prev=AUTH_PREV) as client:
        await client.health()
        await client.health()
    warnings = [
        r
        for r in caplog.records
        if r.name == "mtpanel.telemt.client" and r.levelno == logging.WARNING
    ]
    assert len(warnings) == 1
    assert (
        warnings[0].getMessage()
        == f"telemt node {BASE_URL} accepted only the previous Authorization value"
    )
    assert AUTH not in caplog.text
    assert AUTH_PREV not in caplog.text


# ---------------------------------------------------------------------------
# transport failures
# ---------------------------------------------------------------------------

TRANSPORT_EXCEPTIONS: list[Exception] = [
    httpx.ConnectError("refused"),
    httpx.ConnectTimeout("t"),
    httpx.ReadTimeout("t"),
    httpx.WriteTimeout("t"),
    httpx.PoolTimeout("t"),
    httpx.ReadError("reset"),
    httpx.WriteError("broken"),
    httpx.RemoteProtocolError("Server disconnected without sending a response."),
    httpx.LocalProtocolError("bad request"),
    httpx.ProxyError("proxy"),
    httpx.NetworkError("net"),
    httpx.UnsupportedProtocol("scheme"),
    OSError(111, "Connection refused"),
    ConnectionResetError(),
    BrokenPipeError(),
    TimeoutError(),
]


@pytest.mark.parametrize("exc", TRANSPORT_EXCEPTIONS, ids=lambda e: type(e).__name__)
async def test_network_failures_are_transport_errors(exc: Exception) -> None:
    wire = Wire(exc)
    async with client_for(wire) as client:
        with pytest.raises(TelemtTransportError) as caught:
            await client.health()
    error = caught.value
    assert error.kind == "transport"
    assert error.status is None
    assert error.code is None
    assert error.endpoint == "GET /v1/health"
    expected = "timeout" if isinstance(exc, TimeoutError) else type(exc).__name__
    assert str(error) == f"telemt GET /v1/health: {expected}"
    assert error.__context__ is None
    assert error.__cause__ is None
    assert len(wire.requests) == 1


async def test_an_httpx_error_message_that_echoes_a_header_never_reaches_the_error() -> None:
    exc = httpx.LocalProtocolError(f"Illegal header value b'{AUTH}'")
    wire = Wire(exc)
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtTransportError) as caught:
            await client.health()
    text = _all_text(caught.value)
    assert AUTH not in text
    assert "Illegal header" not in text
    assert caught.value.__context__ is None


async def test_a_compressed_body_is_a_server_error() -> None:
    wire = Wire(
        httpx.Response(
            200,
            headers={"content-encoding": "gzip"},
            stream=Chunks(b"definitely not gzip data"),
        )
    )
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError, match="unsupported content encoding") as caught:
            await client.health()
    assert caught.value.__context__ is None


async def test_a_bug_in_the_transport_is_not_hidden_as_a_network_error() -> None:
    wire = Wire(RuntimeError("bug"))
    async with client_for(wire) as client:
        with pytest.raises(RuntimeError, match="bug"):
            await client.health()


# ---------------------------------------------------------------------------
# no redirects
# ---------------------------------------------------------------------------


async def test_redirects_are_not_followed_and_the_header_does_not_travel() -> None:
    wire = Wire(
        httpx.Response(302, headers={"location": "http://198.51.100.7/v1/health"}),
        ok(HEALTH),
    )
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert caught.value.status == 302
    assert len(wire.requests) == 1  # the second scripted response was never requested


# ---------------------------------------------------------------------------
# size limits
# ---------------------------------------------------------------------------


class Chunks(httpx.AsyncByteStream):
    """A body of the given chunks with no content-length (chunked transfer)."""

    def __init__(self, *chunks: bytes) -> None:
        self.chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            yield chunk


def _envelope_bytes() -> bytes:
    return json.dumps({"ok": True, "data": HEALTH, "revision": "r"}).encode()


async def test_a_body_exactly_at_the_limit_is_accepted() -> None:
    body = _envelope_bytes()
    wire = Wire(httpx.Response(200, stream=Chunks(body[:10], body[10:])))
    async with client_for(wire, max_response_bytes=len(body)) as client:
        reply = await client.health()
    assert reply.data.status == "ok"


async def test_a_body_one_byte_over_the_limit_is_refused() -> None:
    body = _envelope_bytes()
    wire = Wire(httpx.Response(200, stream=Chunks(body[:10], body[10:])))
    async with client_for(wire, max_response_bytes=len(body) - 1) as client:
        with pytest.raises(TelemtServerError, match="response too large") as caught:
            await client.health()
    assert caught.value.endpoint == "GET /v1/health"


async def test_the_declared_content_length_is_checked_before_reading() -> None:
    body = _envelope_bytes()
    wire = Wire(httpx.Response(200, content=body))  # httpx sets content-length
    async with client_for(wire, max_response_bytes=len(body) - 1) as client:
        with pytest.raises(TelemtServerError, match="response too large"):
            await client.health()
    wire = Wire(httpx.Response(200, content=body))
    async with client_for(wire, max_response_bytes=len(body)) as client:
        await client.health()


async def test_a_lying_content_length_is_still_bounded_while_streaming() -> None:
    body = _envelope_bytes()
    response = httpx.Response(200, headers={"content-length": "5"}, stream=Chunks(body, body))
    wire = Wire(response)
    async with client_for(wire, max_response_bytes=len(body) + 10) as client:
        with pytest.raises(TelemtServerError, match="response too large"):
            await client.health()


async def test_a_non_numeric_content_length_is_ignored() -> None:
    body = _envelope_bytes()
    wire = Wire(httpx.Response(200, headers={"content-length": "lots"}, stream=Chunks(body)))
    async with client_for(wire) as client:
        await client.health()


async def test_an_oversized_error_body_is_refused_too() -> None:
    wire = Wire(httpx.Response(500, stream=Chunks(b"x" * 100, b"y" * 100)))
    async with client_for(wire, max_response_bytes=150) as client:
        with pytest.raises(TelemtServerError, match="response too large"):
            await client.health()


class Tracked(Chunks):
    """``Chunks`` that counts how often the transport was told to release the body and whether
    anybody read it."""

    def __init__(self, *chunks: bytes) -> None:
        super().__init__(*chunks)
        self.closed = 0
        self.iterated = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        self.iterated = True
        async for chunk in super().__aiter__():
            yield chunk

    async def aclose(self) -> None:
        self.closed += 1


@pytest.mark.parametrize(
    ("headers", "limit"),
    [
        pytest.param({}, None, id="read-to-the-end"),
        pytest.param({}, 20, id="over-the-limit-while-streaming"),
        pytest.param({"content-length": "1000"}, 20, id="declared-over-the-limit"),
    ],
)
async def test_the_response_body_is_always_released(
    headers: dict[str, str], limit: int | None
) -> None:
    body = _envelope_bytes()
    tracked = Tracked(body[:20], body[20:])
    wire = Wire(httpx.Response(200, headers=headers, stream=tracked))
    kwargs = {} if limit is None else {"max_response_bytes": limit}
    async with client_for(wire, **kwargs) as client:
        try:
            await client.health()
        except TelemtServerError:
            assert limit is not None
        else:
            assert limit is None
    assert tracked.closed >= 1
    if "content-length" in headers:
        assert not tracked.iterated  # refused on the header alone, not a byte was read


async def test_an_endless_body_is_cut_at_the_limit_not_buffered() -> None:
    class Endless(httpx.AsyncByteStream):
        def __init__(self) -> None:
            self.sent = 0
            self.closed = 0

        async def __aiter__(self) -> AsyncIterator[bytes]:
            while True:
                self.sent += 1
                yield b"x" * 10
                await asyncio.sleep(0)  # let the client's deadline run

        async def aclose(self) -> None:
            self.closed += 1

    stream = Endless()
    wire = Wire(httpx.Response(200, stream=stream))
    async with client_for(
        wire, max_response_bytes=100, timeouts=ClientTimeouts(total=2.0)
    ) as client:
        with pytest.raises(TelemtServerError, match="response too large"):
            await client.health()
    assert stream.sent == 11  # the 11th chunk crosses the 100 byte limit; nothing after it
    assert stream.closed >= 1


async def test_the_default_limit_admits_a_thousand_users() -> None:
    users = []
    for i in range(1000):
        user = _fresh_user()
        user["username"] = f"user-{i:04d}"
        users.append(user)
    wire = Wire(ok(users))
    async with client_for(wire) as client:
        reply = await client.users()
    assert len(reply.data) == 1000
    assert len(wire.requests) == 1


# ---------------------------------------------------------------------------
# time limits and cancellation
# ---------------------------------------------------------------------------


def _async_client(
    handler: Callable[[httpx.Request], Coroutine[None, None, httpx.Response]], **kw: Any
) -> TelemtClient:
    return TelemtClient(
        BASE_URL,
        AUTH,
        transport=httpx.MockTransport(handler),
        timeouts=ClientTimeouts(total=kw.pop("total", 0.05)),
        **kw,
    )


async def test_a_silent_node_ends_at_the_total_deadline() -> None:
    async def silent(request: httpx.Request) -> httpx.Response:
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    async with _async_client(silent) as client:
        with pytest.raises(TelemtTransportError) as caught:
            await asyncio.wait_for(client.health(), timeout=5)
    assert str(caught.value) == "telemt GET /v1/health: timeout"
    assert caught.value.__context__ is None


async def test_a_node_dripping_its_body_cannot_outlive_the_total_deadline() -> None:
    body = _envelope_bytes()

    class Drip(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            for i in range(len(body)):
                await asyncio.sleep(0.02)  # every chunk arrives "in time" for a read timeout
                yield body[i : i + 1]

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=Drip())

    async with _async_client(handler, total=0.1) as client:
        with pytest.raises(TelemtTransportError, match="timeout"):
            await asyncio.wait_for(client.health(), timeout=5)


async def test_a_fast_answer_is_not_cut_by_the_deadline() -> None:
    async def fast(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.01)
        return ok(HEALTH)

    async with _async_client(fast, total=2.0) as client:
        assert (await client.health()).data.status == "ok"


async def test_cancellation_is_not_swallowed() -> None:
    started = asyncio.Event()

    async def silent(request: httpx.Request) -> httpx.Response:
        started.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    async with _async_client(silent, total=30.0) as client:
        task = asyncio.create_task(client.health())
        await asyncio.wait_for(started.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------


async def test_no_secret_reaches_the_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    wire = Wire(
        err(401, "unauthorized", LEAKY),
        ok({"user": USER, "secret": SECRET}, status=201),
        err(409, "user_exists", LEAKY),
        httpx.ConnectError(f"refused {AUTH}"),
        err(500, "internal_error", LEAKY),
        ok(USER),
    )
    async with client_for(wire, prev=AUTH_PREV) as client:
        await client.create_user("alice", SECRET)
        for call in (
            lambda: client.create_user("alice", SECRET),
            lambda: client.health(),
            lambda: client.patch_user("alice", {"secret": OTHER_SECRET}),
        ):
            with pytest.raises(TelemtError):
                await call()
        await client.user("alice")
    for fragment in (SECRET, OTHER_SECRET, AUTH, AUTH_PREV, "tg://proxy", "leak "):
        assert fragment not in caplog.text
    assert not [
        r
        for r in caplog.records
        if "authorization" in r.getMessage().lower() and AUTH in r.getMessage()
    ]
