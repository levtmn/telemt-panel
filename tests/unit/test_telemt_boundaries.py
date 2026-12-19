"""Pins for mtpanel.telemt that the behavioural tests do not reach: exact boundaries, defaults,
exact error texts and the rule that no secret-bearing field shows up in a ``repr``.

Each test names the constant or comparison it pins, so that a changed ``<`` / ``<=``, a shifted
status range or a flipped default fails here and not in production.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from dataclasses import FrozenInstanceError
from typing import Any, get_args

import httpx
import pytest
from pydantic import ValidationError

import mtpanel.telemt as telemt_package
from mtpanel.telemt import client as client_module
from mtpanel.telemt import errors as errors_module
from mtpanel.telemt import models as models_module
from mtpanel.telemt.client import DEFAULT_MAX_RESPONSE_BYTES, ClientTimeouts, TelemtClient
from mtpanel.telemt.errors import (
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    TelemtServerError,
    TelemtTransportError,
)
from mtpanel.telemt.models import (
    Health,
    Reply,
    SecurityPosture,
    StatsSummary,
    SystemInfo,
    TlsDomainLink,
    TlsDomains,
    UserInfo,
    UserLimits,
    UserLinks,
    build_create_payload,
    build_patch_payload,
    check_username,
    format_expiration,
    secret_from_links,
)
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

DOMAIN = "tls.example.com"
HEALTH = {"status": "ok", "read_only": False}


# ---------------------------------------------------------------------------
# public surface
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "module",
    [telemt_package, client_module, errors_module, models_module],
    ids=lambda m: m.__name__,
)
def test_every_exported_name_exists(module: Any) -> None:
    exported = list(module.__all__)
    assert exported
    assert len(exported) == len(set(exported))
    for name in exported:
        assert hasattr(module, name), name


def test_the_package_re_exports_the_modules_public_names() -> None:
    for module in (client_module, errors_module, models_module):
        for name in module.__all__:
            assert getattr(telemt_package, name) is getattr(module, name), name


def test_limits_of_the_client() -> None:
    assert DEFAULT_MAX_RESPONSE_BYTES == 32 * 1024 * 1024
    assert client_module._MAX_ERROR_BODY_PARSE == 64 * 1024


# ---------------------------------------------------------------------------
# defaults of the models (a missing optional field must not become a surprising value)
# ---------------------------------------------------------------------------


def test_health_read_only_defaults_to_false() -> None:
    assert Health.model_validate({"status": "ok"}).read_only is False


def test_system_info_optional_fields_default_to_empty() -> None:
    info = SystemInfo.model_validate(
        {
            "version": "3.5.11",
            "process_started_at_epoch_secs": 1,
            "uptime_seconds": 2.0,
            "config_reload_count": 3,
        }
    )
    assert (info.config_hash, info.target_arch, info.target_os, info.build_profile) == ("",) * 4
    assert (info.git_commit, info.build_time_utc, info.rustc_version) == (None, None, None)
    assert (info.config_path, info.last_config_reload_epoch_secs) == (None, None)


def test_security_posture_text_fields_default_to_empty() -> None:
    posture = SecurityPosture.model_validate(
        {
            "api_read_only": False,
            "api_whitelist_enabled": True,
            "api_whitelist_entries": 1,
            "api_auth_header_enabled": True,
            "proxy_protocol_enabled": False,
            "telemetry_core_enabled": True,
            "telemetry_user_enabled": True,
        }
    )
    assert (posture.log_level, posture.telemetry_me_level) == ("", "")


def test_tls_domains_default_to_nothing() -> None:
    domains = TlsDomains.model_validate({})
    assert (domains.tls_domain, domains.tls_domains) == ("", ())
    assert domains.all_domains == ()


def test_stats_summary_class_lists_default_to_empty() -> None:
    summary = StatsSummary.model_validate(
        {
            "uptime_seconds": 1.0,
            "connections_total": 2,
            "connections_bad_total": 3,
            "handshake_timeouts_total": 4,
            "configured_users": 5,
        }
    )
    assert summary.connections_bad_by_class == ()
    assert summary.handshake_failures_by_class == ()


def test_user_info_recent_ips_and_links_default_to_empty() -> None:
    data = user_json()
    for key in ("recent_unique_ips", "recent_unique_ips_list", "links"):
        del data[key]
    user = UserInfo.model_validate(data)
    assert user.recent_unique_ips == 0
    assert user.recent_unique_ips_list == ()
    assert user.links == UserLinks()
    assert user.observed_secret() is None


# ---------------------------------------------------------------------------
# no secret in a repr, whichever link list carries it
# ---------------------------------------------------------------------------

_LINK = {
    "classic": f"tg://proxy?server=203.0.113.10&port=443&secret={SECRET}",
    "secure": f"tg://proxy?server=203.0.113.10&port=443&secret=dd{SECRET}",
    "tls": tls_link(),
}


@pytest.mark.parametrize("field", ["classic", "secure", "tls"])
def test_no_link_list_is_shown_by_repr_or_str(field: str) -> None:
    links = UserLinks.model_validate({field: [_LINK[field]]})
    user = UserInfo.model_validate(user_json(links={field: [_LINK[field]]}))
    for shown in (repr(links), str(links), repr(user), str(user), f"{user!r}", f"{links}"):
        assert SECRET not in shown
        assert "tg://" not in shown
        assert "secret=" not in shown


def test_the_domain_links_list_is_not_shown_by_repr_or_str() -> None:
    link = tls_link(domain="cdn.example.org")
    links = UserLinks.model_validate({"tls_domains": [{"domain": "cdn.example.org", "link": link}]})
    user = UserInfo.model_validate(user_json(links=links.model_dump()))
    for shown in (repr(links), str(links), repr(user), str(user)):
        assert SECRET not in shown
        assert "tg://" not in shown
        assert "cdn.example.org" not in shown  # the whole field is out of the repr
    assert SECRET not in repr(TlsDomainLink(domain="cdn.example.org", link=link))
    assert SECRET not in str(TlsDomainLink(domain="cdn.example.org", link=link))


def test_a_validation_error_of_the_links_does_not_echo_them() -> None:
    bad = user_json(links={"tls": [f"tg://x?secret=ee{SECRET}"], "secure": 5})
    with pytest.raises(ValidationError) as caught:
        UserInfo.model_validate(bad)
    assert SECRET not in str(caught.value.errors(include_input=False, include_url=False))


# ---------------------------------------------------------------------------
# what counts as a link of the node (secret_from_links)
# ---------------------------------------------------------------------------

_QUERY = f"server=203.0.113.10&port=443&secret=ee{SECRET}{DOMAIN.encode().hex()}"


@pytest.mark.parametrize(
    ("link", "expected"),
    [
        (f"tg://proxy?{_QUERY}", SECRET),
        (f"TG://PROXY?{_QUERY}", SECRET),
        (f"tg://proxy/?{_QUERY}", SECRET),
        (f"tg:proxy?{_QUERY}", SECRET),
        (f"tg://socks?{_QUERY}", None),
        (f"tg://proxyx?{_QUERY}", None),
        (f"tg://proxyX?{_QUERY}", None),
        (f"tg://Xproxy?{_QUERY}", None),
        (f"tg://xproxy?{_QUERY}", None),
        (f"https://t.me/proxy?{_QUERY}", None),
        (f"http://proxy?{_QUERY}", None),
        (f"proxy?{_QUERY}", None),
        (f"tg://proxy?{_QUERY}&secret=ee{OTHER_SECRET}{DOMAIN.encode().hex()}", None),
        ("tg://proxy?server=203.0.113.10&port=443", None),
        (f"tg://proxy?server=203.0.113.10&port=443&secret=dd{SECRET}", None),
        (f"tg://proxy?server=203.0.113.10&port=443&secret=ee{SECRET}", None),  # no domain tail
        (f"tg://proxy?server=203.0.113.10&port=443&secret=ee{SECRET}0", None),  # odd tail
        (f"tg://proxy?server=203.0.113.10&port=443&secret=ee{SECRET[:-1]}", None),
        (f"tg://proxy?server=203.0.113.10&port=443&secret=ee{SECRET[:-1]}g74", None),
    ],
)
def test_which_links_carry_a_usable_secret(link: str, expected: str | None) -> None:
    assert secret_from_links([link]) == expected


# ---------------------------------------------------------------------------
# messages of the validation errors the client raises before any I/O
# ---------------------------------------------------------------------------


def _message(call: Callable[[], object]) -> str:
    with pytest.raises(ValueError) as caught:  # noqa: PT011
        call()
    return str(caught.value)


def test_constructor_error_messages() -> None:
    assert _message(lambda: TelemtClient("http://node-a.test:notaport", AUTH)) == (
        "base_url is not a valid URL"
    )
    assert _message(lambda: TelemtClient("http://user:pw@node-a.test:9091", AUTH)) == (
        "base_url must not contain credentials"
    )
    assert _message(lambda: TelemtClient("http://node-a.test:9091/v1", AUTH)) == (
        "base_url must be scheme://host[:port] without a path or query"
    )
    assert _message(lambda: TelemtClient("ftp://node-a.test", AUTH)) == (
        "base_url must be an http:// or https:// URL with a host"
    )
    assert _message(lambda: TelemtClient(BASE_URL, "bad\nvalue")) == (
        "auth_header must be non-empty printable ASCII without edge spaces"
    )
    assert _message(lambda: TelemtClient(BASE_URL, AUTH, auth_header_prev="bad\nvalue")) == (
        "auth_header_prev must be non-empty printable ASCII without edge spaces"
    )
    assert _message(lambda: TelemtClient(BASE_URL, None, auth_header_prev=AUTH_PREV)) == (
        "auth_header_prev requires auth_header"
    )
    assert _message(lambda: TelemtClient(BASE_URL, AUTH, max_response_bytes=0)) == (
        "max_response_bytes must be positive"
    )


@pytest.mark.parametrize("value", ["a b", "a  b", "~", "Bearer x", "!", "x" * 500])
def test_every_printable_ascii_header_is_accepted(value: str) -> None:
    assert TelemtClient(BASE_URL, value) is not None


@pytest.mark.parametrize("value", ["\x1f", "\x7f", "café", "a\tb", "\n", " ", "  ", "x ", " x"])
def test_control_non_ascii_and_edge_space_headers_are_refused(value: str) -> None:
    with pytest.raises(ValueError, match="printable ASCII"):
        TelemtClient(BASE_URL, value)


def test_a_one_byte_response_limit_is_a_valid_configuration() -> None:
    assert TelemtClient(BASE_URL, AUTH, max_response_bytes=1) is not None


def test_payload_builder_error_messages() -> None:
    assert _message(lambda: check_username("a b")) == "invalid telemt user name"
    assert _message(lambda: check_username("..")) == "invalid telemt user name"
    assert _message(lambda: build_create_payload("alice", SECRET[:-1])) == (
        "secret must be exactly 32 hex characters"
    )
    assert _message(lambda: build_create_payload("alice", SECRET, enabled=1)) == (  # type: ignore[arg-type]
        "enabled must be a bool"
    )
    assert _message(lambda: build_patch_payload({"enabled": "yes"})) == (
        "enabled must be a bool or None"
    )
    assert _message(lambda: build_patch_payload({"bogus": 1})) == "unknown patch field: 'bogus'"
    assert _message(lambda: build_patch_payload({"max_tcp_conns": -1})) == (
        "max_tcp_conns must be a non-negative integer"
    )


def test_a_null_secret_in_a_patch_is_passed_on_as_null() -> None:
    # ``secret: null`` means "unchanged" to telemt; the builder must not drop or rewrite it.
    assert build_patch_payload({"secret": None}) == {"secret": None}
    assert build_patch_payload({"enabled": None}) == {"enabled": None}


# ---------------------------------------------------------------------------
# HTTP status classification: boundaries
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "kind", "klass"),
    [
        (302, "server", TelemtServerError),
        (399, "server", TelemtServerError),
        (400, "bad_request", TelemtBadRequest),
        (413, "bad_request", TelemtBadRequest),
        (422, "bad_request", TelemtBadRequest),
        (499, "bad_request", TelemtBadRequest),
        (500, "server", TelemtServerError),
        (503, "server", TelemtServerError),
        (599, "server", TelemtServerError),
        (408, "server", TelemtServerError),
        (425, "server", TelemtServerError),
        (429, "server", TelemtServerError),
        (401, "auth", TelemtAuthError),
        (403, "auth", TelemtAuthError),
        (404, "not_found", TelemtNotFound),
        (409, "conflict", TelemtConflict),
    ],
)
async def test_status_classification_boundaries(
    status: int, kind: str, klass: type[TelemtError]
) -> None:
    wire = Wire(httpx.Response(status))
    async with client_for(wire) as client:
        with pytest.raises(TelemtError) as caught:
            await client.health()
    assert type(caught.value) is klass
    assert caught.value.kind == kind
    assert caught.value.status == status
    assert str(caught.value) == f"telemt GET /v1/health: HTTP {status}"


async def test_a_telemt_error_code_is_part_of_the_message() -> None:
    wire = Wire(err(409, "user_exists"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtConflict) as caught:
            await client.create_user("alice", SECRET)
    assert str(caught.value) == "telemt POST /v1/users: HTTP 409 user_exists"
    assert caught.value.code == "user_exists"


async def test_a_reload_in_progress_conflict_is_a_server_error_with_its_code() -> None:
    wire = Wire(err(409, "reload_in_progress"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert (caught.value.status, caught.value.code) == (409, "reload_in_progress")
    assert str(caught.value) == "telemt GET /v1/health: HTTP 409 reload_in_progress"


# ---------------------------------------------------------------------------
# the 64 KiB cap on parsing an error body, and the response size cap
# ---------------------------------------------------------------------------


def _padded_error(total: int, code: str = "user_exists") -> bytes:
    head = b'{"ok":false,"error":{"code":"' + code.encode() + b'","message":"'
    tail = b'"},"request_id":1}'
    body = head + b"x" * (total - len(head) - len(tail)) + tail
    assert len(body) == total
    return body


@pytest.mark.parametrize(("size", "parsed"), [(65535, True), (65536, True), (65537, False)])
async def test_error_bodies_up_to_64_kib_are_read_for_their_code(size: int, parsed: bool) -> None:
    wire = Wire(httpx.Response(409, content=_padded_error(size)))
    async with client_for(wire) as client:
        with pytest.raises(TelemtConflict) as caught:
            await client.create_user("alice", SECRET)
    assert caught.value.code == ("user_exists" if parsed else None)
    assert caught.value.user_exists is parsed


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>nope</html>",
        b"[1]",
        b'{"ok":true}',
        b'{"ok":false}',
        b'{"ok":false,"error":5}',
        b'{"ok":false,"error":{"code":5}}',
        b'{"ok":false,"error":{"code":"Not Found"}}',
    ],
)
async def test_a_404_without_a_telemt_error_envelope_is_not_a_missing_user(body: bytes) -> None:
    wire = Wire(httpx.Response(404, content=body))
    async with client_for(wire) as client:
        with pytest.raises(TelemtNotFound) as caught:
            await client.user("alice")
    assert caught.value.code is None
    assert caught.value.route is False
    assert caught.value.is_missing_user is False


async def test_a_404_for_an_unknown_route_is_flagged_as_a_route_error() -> None:
    wire = Wire(err(404, "not_found", "Route not found"))
    async with client_for(wire) as client:
        with pytest.raises(TelemtNotFound) as caught:
            await client.user("alice")
    assert (caught.value.code, caught.value.route) == ("not_found", True)
    assert caught.value.is_missing_user is False


async def test_a_404_for_an_unknown_user_is_none() -> None:
    wire = Wire(err(404, "not_found", "User not found"), err(404, "not_found", "User not found"))
    async with client_for(wire) as client:
        assert await client.user("alice") is None
        assert await client.delete_user("alice") is None


class _Chunks(httpx.AsyncByteStream):
    """A body of the given chunks with no content-length (chunked transfer)."""

    def __init__(self, *chunks: bytes) -> None:
        self.chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self.chunks:
            yield chunk


def _health_body() -> bytes:
    return json.dumps({"ok": True, "data": HEALTH, "revision": "r"}).encode()


async def test_the_response_cap_is_inclusive() -> None:
    body = _health_body()
    wire = Wire(httpx.Response(200, content=body), httpx.Response(200, content=body))
    async with client_for(wire, max_response_bytes=len(body)) as client:
        assert (await client.health()).data.status == "ok"
    wire = Wire(httpx.Response(200, content=body))
    async with client_for(wire, max_response_bytes=len(body) - 1) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert str(caught.value) == "telemt GET /v1/health: response too large"
    assert caught.value.status is None


async def test_a_declared_length_above_the_cap_is_refused_before_reading() -> None:
    body = _health_body()
    wire = Wire(httpx.Response(200, content=body, headers={"content-length": str(len(body))}))
    async with client_for(wire, max_response_bytes=len(body) - 1) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert str(caught.value) == "telemt GET /v1/health: response too large"


async def test_a_compressed_answer_is_refused_with_a_fixed_message() -> None:
    response = httpx.Response(
        200, headers={"content-encoding": "gzip"}, stream=_Chunks(b"definitely not gzip data")
    )
    wire = Wire(response)
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.health()
    assert str(caught.value) == "telemt GET /v1/health: unsupported content encoding"
    assert caught.value.status is None


# ---------------------------------------------------------------------------
# validation summaries never carry values, and are bounded
# ---------------------------------------------------------------------------


_REQUIRED = (
    "username",
    "enabled",
    "in_runtime",
    "current_connections",
    "active_unique_ips",
    "active_unique_ips_list",
    "total_octets",
)
_FIRST_FIVE = (
    "user.username: missing; user.enabled: missing; user.in_runtime: missing; "
    "user.current_connections: missing; user.active_unique_ips: missing"
)


@pytest.mark.parametrize(
    ("keep", "summary"),
    [
        # seven required fields missing: five are listed, two are counted
        ((), f"{_FIRST_FIVE}; +2 more"),
        # six missing: five listed, one counted
        (("total_octets",), f"{_FIRST_FIVE}; +1 more"),
        # exactly five missing: all listed, nothing counted
        (("active_unique_ips_list", "total_octets"), _FIRST_FIVE),
        # one missing
        (_REQUIRED[:-1], "user.total_octets: missing"),
    ],
)
async def test_validation_summaries_are_bounded_and_value_free(
    keep: tuple[str, ...], summary: str
) -> None:
    full = user_json()
    wire = Wire(ok({"user": {key: full[key] for key in keep}, "secret": SECRET}, status=201))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.create_user("alice", SECRET)
    assert str(caught.value) == f"telemt POST /v1/users: invalid response ({summary})"
    assert caught.value.status == 201


async def test_a_top_level_schema_mismatch_names_the_field_and_the_error_type() -> None:
    wire = Wire(ok({"status": 5}), ok({"read_only": True}))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as wrong_type:
            await client.health()
        with pytest.raises(TelemtServerError) as missing:
            await client.health()
    assert str(wrong_type.value) == "telemt GET /v1/health: invalid response (status: string_type)"
    assert str(missing.value) == "telemt GET /v1/health: invalid response (status: missing)"


async def test_a_list_element_mismatch_is_named_by_its_index() -> None:
    wire = Wire(ok([user_json(), {"username": "bob"}]))
    async with client_for(wire) as client:
        with pytest.raises(
            TelemtServerError, match=r"\(1\.enabled: missing; 1\.in_runtime: missing;"
        ):
            await client.users()


# ---------------------------------------------------------------------------
# a failed response never changes which header is preferred
# ---------------------------------------------------------------------------


async def test_no_answer_confirms_no_header() -> None:
    wire = Wire(httpx.ConnectError("down"))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtTransportError):
            await client.health()
        assert client.auth_slot is None


async def test_any_answer_past_the_auth_gate_confirms_the_header_that_got_through() -> None:
    # telemt checks Authorization first: a 500 or a 409 was produced for an accepted header.
    wire = Wire(err(401, "unauthorized"), err(500, "internal_error"), err(409, "revision_conflict"))
    async with client_for(wire, prev=AUTH_PREV) as client:
        with pytest.raises(TelemtServerError):
            await client.health()
        assert client.auth_slot == "previous"
        with pytest.raises(TelemtConflict):
            await client.health()
        assert client.auth_slot == "previous"
    assert wire.auth == [AUTH, AUTH_PREV, AUTH_PREV]


async def test_every_error_class_is_a_telemt_error_with_the_documented_kind() -> None:
    kinds: dict[Callable[..., TelemtError], str] = {
        TelemtAuthError: "auth",
        TelemtBadRequest: "bad_request",
        TelemtConflict: "conflict",
        TelemtNotFound: "not_found",
        TelemtServerError: "server",
    }
    for klass, kind in kinds.items():
        error = klass("x")
        assert isinstance(error, TelemtError)
        assert error.kind == kind


def test_the_default_timeouts_are_applied_to_the_http_client() -> None:
    timeouts = ClientTimeouts()
    assert (timeouts.connect, timeouts.read, timeouts.write, timeouts.pool, timeouts.total) == (
        5.0,
        15.0,
        15.0,
        5.0,
        30.0,
    )


# ---------------------------------------------------------------------------
# limits of the link parser and the IP validator
# ---------------------------------------------------------------------------


def _link_with_query_fields(total: int) -> str:
    """A fake-TLS link whose query has exactly ``total`` fields (the secret is one of them)."""
    filler = "&".join(f"x{i}=1" for i in range(total - 1))
    return f"tg://proxy?{filler}&secret=ee{SECRET}{DOMAIN.encode().hex()}"


@pytest.mark.parametrize(
    ("fields", "expected"), [(31, SECRET), (32, SECRET), (33, None), (200, None)]
)
def test_a_link_with_more_than_32_query_fields_is_ignored(
    fields: int, expected: str | None
) -> None:
    assert secret_from_links([_link_with_query_fields(fields)]) == expected


def test_an_ip_list_entry_that_is_not_an_address_is_a_validation_error_without_its_value() -> None:
    bad = user_json(active_unique_ips_list=["203.0.113.5", "not-an-ip-secret"])
    with pytest.raises(ValidationError, match="not an IP address") as caught:
        UserInfo.model_validate(bad)
    # the validator's own message never repeats the value (the client drops ``input`` as well)
    errors = caught.value.errors(include_input=False, include_url=False)
    assert [e["msg"] for e in errors] == ["Value error, not an IP address"]
    assert "not-an-ip-secret" not in str(errors)


def test_a_bad_expiration_is_a_validation_error_that_does_not_repeat_the_value() -> None:
    bad = user_json(expiration_rfc3339="tomorrow-secret")
    with pytest.raises(ValidationError, match="not an RFC 3339 timestamp") as caught:
        UserInfo.model_validate(bad)
    errors = caught.value.errors(include_input=False, include_url=False)
    assert [e["msg"] for e in errors] == ["Value error, not an RFC 3339 timestamp"]
    assert [e["loc"] for e in errors] == [("expiration_rfc3339",)]


def test_expiration_error_messages() -> None:
    text = "expiration must be epoch seconds, a datetime, an RFC 3339 string or None"
    assert _message(lambda: format_expiration(True)) == text
    assert _message(lambda: format_expiration(1.5)) == text  # type: ignore[arg-type]
    assert _message(lambda: format_expiration([1])) == text  # type: ignore[arg-type]
    assert _message(lambda: build_patch_payload({"expiration_rfc3339": 1.5})) == (
        "expiration_rfc3339 must be epoch seconds, a datetime or a string"
    )
    assert _message(lambda: build_patch_payload({"expiration_rfc3339": True})) == text
    assert _message(lambda: build_create_payload("alice", SECRET, expiration=True)) == text


def test_ad_tag_and_limit_error_messages() -> None:
    tag = "user_ad_tag must be exactly 32 hex characters"
    bad_limits = UserLimits(user_ad_tag="xyz")
    assert _message(lambda: build_create_payload("alice", SECRET, limits=bad_limits)) == tag
    assert _message(lambda: build_patch_payload({"user_ad_tag": "xyz"})) == tag
    assert _message(lambda: build_patch_payload({"secret": 5})) == (
        "secret must be exactly 32 hex characters"
    )
    for field in ("data_quota_bytes", "rate_limit_up_bps", "rate_limit_down_bps", "max_unique_ips"):
        assert _message(lambda f=field: build_patch_payload({f: 2**64})) == (  # type: ignore[misc]
            f"{field} must be a non-negative integer"
        )
        assert build_patch_payload({field: 2**64 - 1}) == {field: 2**64 - 1}
        assert build_patch_payload({field: 0}) == {field: 0}


@pytest.mark.parametrize(
    "value",
    [
        Reply(data=1, revision="r", status=200),
        UserLimits(max_tcp_conns=1),
        ClientTimeouts(),
    ],
    ids=["Reply", "UserLimits", "ClientTimeouts"],
)
def test_the_value_types_are_frozen_and_slotted(value: Any) -> None:
    first_field = next(iter(value.__dataclass_fields__))
    with pytest.raises(FrozenInstanceError):
        setattr(value, first_field, None)
    assert not hasattr(value, "__dict__")
    with pytest.raises((AttributeError, TypeError)):
        value.surprise = 1


def test_a_reply_flags_only_http_202_as_pending() -> None:
    assert [
        Reply(data=0, revision="r", status=s).runtime_pending for s in (200, 201, 202, 203)
    ] == [
        False,
        False,
        True,
        False,
    ]
    assert Reply(data=0, revision="r", status=200).auth_slot == "current"


def test_the_auth_slot_and_error_kind_vocabularies() -> None:
    assert get_args(models_module.AuthSlot) == ("current", "previous")
    assert get_args(errors_module.ErrorKind) == (
        "transport",
        "server",
        "auth",
        "bad_request",
        "conflict",
        "not_found",
    )
    assert get_args(errors_module.ErrorKind) == errors_module.ERROR_KINDS


async def test_a_listing_with_a_repeated_user_name_is_refused() -> None:
    wire = Wire(ok([user_json(), user_json()]))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.users()
    assert str(caught.value) == "telemt GET /v1/users: invalid response (duplicate user names)"
    assert caught.value.status == 200


async def test_a_create_answer_with_another_secret_is_refused() -> None:
    wire = Wire(ok({"user": user_json(), "secret": OTHER_SECRET}, status=201))
    async with client_for(wire) as client:
        with pytest.raises(TelemtServerError) as caught:
            await client.create_user("alice", SECRET)
    assert str(caught.value) == "telemt POST /v1/users: the node stored a different secret"
    assert caught.value.status == 201
    assert SECRET not in repr(caught.value)
    assert OTHER_SECRET not in repr(caught.value)


async def test_a_create_answer_echoing_the_secret_in_another_case_is_accepted() -> None:
    wire = Wire(ok({"user": user_json(), "secret": SECRET.upper()}, status=201))
    async with client_for(wire) as client:
        reply = await client.create_user("alice", SECRET)
    assert reply.status == 201
    assert reply.runtime_pending is False


def test_the_connection_pool_is_small_and_never_keeps_idle_connections() -> None:
    # telemt closes every API connection after 15 s, so an idle pooled connection is a trap.
    pool = TelemtClient(BASE_URL, AUTH)._http._transport._pool  # type: ignore[attr-defined]
    assert pool._max_connections == 8
    assert pool._max_keepalive_connections == 0


async def test_an_oversized_404_body_is_not_read_for_a_code_or_a_route_message() -> None:
    wire = Wire(httpx.Response(404, content=_padded_error(64 * 1024 + 1, code="not_found")))
    async with client_for(wire) as client:
        with pytest.raises(TelemtNotFound) as caught:
            await client.user("alice")
    assert caught.value.code is None
    assert caught.value.route is False
