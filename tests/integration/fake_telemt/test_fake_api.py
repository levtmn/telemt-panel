"""The fake telemt's HTTP behaviour, pinned with raw ``httpx`` (the client is not involved, so a bug
in the client cannot mask a drift of the fake).

Every expectation was taken from the telemt 3.5.11 source (``src/api``): the field names and order
are those of the Rust structs, the error texts are the ones the handlers return.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest
import pytest_asyncio

from tests.integration.fake_telemt import SECRET_A, SECRET_B, SECRET_C
from tests.integration.fake_telemt.node import FakeNode

REVISION = re.compile(r"[0-9a-f]{64}")

# Field order of the Rust structs (``model/users.rs``, ``model.rs``, ``runtime_zero.rs``).
USER_INFO_FIELDS = [
    "username",
    "enabled",
    "in_runtime",
    "user_ad_tag",
    "max_tcp_conns",
    "expiration_rfc3339",
    "data_quota_bytes",
    "rate_limit_up_bps",
    "rate_limit_down_bps",
    "max_unique_ips",
    "current_connections",
    "active_unique_ips",
    "active_unique_ips_list",
    "recent_unique_ips",
    "recent_unique_ips_list",
    "total_octets",
    "links",
]
LINK_FIELDS = ["classic", "secure", "tls", "tls_domains"]
SYSTEM_INFO_FIELDS = [
    "version",
    "target_arch",
    "target_os",
    "build_profile",
    "process_started_at_epoch_secs",
    "uptime_seconds",
    "config_path",
    "config_hash",
    "config_reload_count",
]
SUMMARY_FIELDS = [
    "uptime_seconds",
    "connections_total",
    "connections_bad_total",
    "connections_bad_by_class",
    "handshake_failures_by_class",
    "handshake_timeouts_total",
    "configured_users",
]
POSTURE_FIELDS = [
    "api_read_only",
    "api_whitelist_enabled",
    "api_whitelist_entries",
    "api_auth_header_enabled",
    "proxy_protocol_enabled",
    "log_level",
    "telemetry_core_enabled",
    "telemetry_user_enabled",
    "telemetry_me_level",
]

TLS_HEX = "746c732e6578616d706c652e636f6d"  # hex("tls.example.com")
CDN_HEX = "63646e2e6578616d706c652e6f7267"  # hex("cdn.example.org")


def tls_link(secret: str = SECRET_A, hex_domain: str = TLS_HEX, host: str = "203.0.113.10") -> str:
    return f"tg://proxy?server={host}&port=443&secret=ee{secret}{hex_domain}"


@pytest_asyncio.fixture
async def env(
    fake_node: Callable[..., FakeNode],
) -> AsyncIterator[tuple[FakeNode, httpx.AsyncClient]]:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    assert node.auth_header is not None
    async with node.http(headers={"Authorization": node.auth_header}) as http:
        yield node, http


Env = tuple[FakeNode, httpx.AsyncClient]


def data_of(response: httpx.Response) -> Any:
    body = response.json()
    assert body["ok"] is True
    assert REVISION.fullmatch(body["revision"])
    return body["data"]


def error_of(response: httpx.Response) -> tuple[str, str]:
    body = response.json()
    assert body["ok"] is False
    assert list(body) == ["ok", "error", "request_id"]
    assert list(body["error"]) == ["code", "message"]
    return body["error"]["code"], body["error"]["message"]


# ---------------------------------------------------------------------------
# envelopes: exact bytes
# ---------------------------------------------------------------------------


async def test_health_is_the_exact_envelope(env: Env) -> None:
    node, http = env
    response = await http.get("/v1/health")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json; charset=utf-8"
    assert response.text == (
        '{"ok":true,"data":{"status":"ok","read_only":false},"revision":"'
        + node.state.revision
        + '"}'
    )


async def test_the_user_listing_is_the_exact_json_serde_would_print(env: Env) -> None:
    node, http = env
    node.state.remove_user("bob")
    response = await http.get("/v1/users")
    link = tls_link()
    assert response.text == (
        '{"ok":true,"data":[{"username":"alice","enabled":true,"in_runtime":true,'
        '"user_ad_tag":null,"max_tcp_conns":null,"expiration_rfc3339":null,'
        '"data_quota_bytes":null,"rate_limit_up_bps":null,"rate_limit_down_bps":null,'
        '"max_unique_ips":null,"current_connections":0,"active_unique_ips":0,'
        '"active_unique_ips_list":[],"recent_unique_ips":0,"recent_unique_ips_list":[],'
        '"total_octets":0,"links":{"classic":[],"secure":[],"tls":["' + link + '"],'
        '"tls_domains":[]}}],"revision":"' + node.state.revision + '"}'
    )


async def test_the_error_envelope_is_exact_and_request_ids_count_up(env: Env) -> None:
    _node, http = env
    first = await http.get("/v1/nothing-here")
    second = await http.get("/v1/nothing-here")
    assert first.status_code == 404
    assert first.headers["content-type"] == "application/json; charset=utf-8"
    assert first.text == (
        '{"ok":false,"error":{"code":"not_found","message":"Route not found"},"request_id":1}'
    )
    assert second.json()["request_id"] == 2


async def test_user_info_and_nested_field_order_match_the_rust_struct(env: Env) -> None:
    _node, http = env
    user = data_of(await http.get("/v1/users/alice"))
    assert list(user) == USER_INFO_FIELDS
    assert list(user["links"]) == LINK_FIELDS


async def test_status_documents_match_the_rust_structs(env: Env) -> None:
    node, http = env
    assert list(data_of(await http.get("/v1/system/info"))) == SYSTEM_INFO_FIELDS
    assert list(data_of(await http.get("/v1/stats/summary"))) == SUMMARY_FIELDS
    assert list(data_of(await http.get("/v1/security/posture"))) == POSTURE_FIELDS
    assert list(data_of(await http.get("/v1/health"))) == ["status", "read_only"]
    ready = await http.get("/v1/health/ready")
    assert list(data_of(ready)) == [
        "ready",
        "status",
        "admission_open",
        "healthy_upstreams",
        "total_upstreams",
    ]
    node.state.set_ready(admission_open=False)
    not_ready = await http.get("/v1/health/ready")
    assert list(data_of(not_ready)) == [
        "ready",
        "status",
        "reason",
        "admission_open",
        "healthy_upstreams",
        "total_upstreams",
    ]


async def test_system_info_after_a_config_reload_has_the_last_reload_field(env: Env) -> None:
    node, http = env
    node.state.clock.advance(5)
    await http.post("/v1/users", json={"username": "carol", "secret": SECRET_C})
    info = data_of(await http.get("/v1/system/info"))
    assert list(info)[-2:] == ["config_reload_count", "last_config_reload_epoch_secs"]
    assert info["config_reload_count"] == 1
    assert info["last_config_reload_epoch_secs"] == node.state.clock.now()


async def test_system_info_values(env: Env) -> None:
    node, http = env
    node.state.clock.advance(90)
    info = data_of(await http.get("/v1/system/info"))
    assert info["version"] == "3.5.11"
    assert info["target_os"] == "linux"
    assert info["process_started_at_epoch_secs"] == node.state.process_started_at
    assert info["uptime_seconds"] == 90.0
    assert info["config_hash"] == node.state.revision
    assert info["config_reload_count"] == 0


async def test_summary_posture_and_ready_values(env: Env) -> None:
    node, http = env
    node.state.bump_summary(connections=5, bad=2, handshake_timeouts=1, bad_class="tls")
    summary = data_of(await http.get("/v1/stats/summary"))
    assert summary["connections_total"] == 5
    assert summary["connections_bad_total"] == 2
    assert summary["handshake_timeouts_total"] == 1
    assert summary["connections_bad_by_class"] == [{"class": "tls", "total": 2}]
    assert summary["configured_users"] == 2
    posture = data_of(await http.get("/v1/security/posture"))
    assert posture["api_auth_header_enabled"] is True
    assert posture["api_read_only"] is False
    assert posture["telemetry_user_enabled"] is True
    ready = await http.get("/v1/health/ready")
    assert ready.status_code == 200
    assert data_of(ready)["ready"] is True


async def test_not_ready_is_http_503_with_an_ok_envelope(env: Env) -> None:
    node, http = env
    node.state.set_ready(admission_open=False)
    closed = await http.get("/v1/health/ready")
    assert closed.status_code == 503
    assert data_of(closed)["reason"] == "admission_closed"
    assert data_of(closed)["status"] == "not_ready"
    node.state.set_ready(admission_open=True, healthy_upstreams=0)
    down = await http.get("/v1/health/ready")
    assert down.status_code == 503
    assert data_of(down)["reason"] == "no_healthy_upstreams"
    node.state.set_ready()
    assert (await http.get("/v1/health/ready")).status_code == 200


# ---------------------------------------------------------------------------
# authentication
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "wrong"},
        {"Authorization": ""},
        {"Authorization": "fake-auth-node-a "},
        {"Authorization": "Fake-Auth-Node-A"},
        {"Authorization": "Bearer fake-auth-node-a"},
        {"X-Authorization": "fake-auth-node-a"},
    ],
)
async def test_wrong_or_missing_authorization_is_401(
    fake_node: Callable[..., FakeNode], headers: dict[str, str]
) -> None:
    node = fake_node("node-a")
    async with node.http() as http:
        response = await http.get("/v1/health", headers=headers)
    assert response.status_code == 401
    assert response.text == (
        '{"ok":false,"error":{"code":"unauthorized",'
        '"message":"Missing or invalid Authorization header"},"request_id":1}'
    )


async def test_the_exact_header_is_accepted(env: Env) -> None:
    _node, http = env
    assert (await http.get("/v1/health")).status_code == 200


async def test_auth_is_checked_before_routing_and_for_every_method(
    fake_node: Callable[..., FakeNode],
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    async with node.http() as http:
        for method, path in [
            ("GET", "/nope"),
            ("POST", "/v1/users"),
            ("PATCH", "/v1/users/alice"),
            ("DELETE", "/v1/users/alice"),
            ("POST", "/v1/users/alice/disable"),
            ("GET", "/v1/users/bad%name"),
        ]:
            response = await http.request(method, path)
            assert response.status_code == 401, (method, path)
    assert node.state.usernames == ["alice"]  # nothing was executed


async def test_a_node_without_auth_accepts_any_or_no_header(
    fake_node: Callable[..., FakeNode],
) -> None:
    node = fake_node("node-a", auth_header=None)
    assert node.auth_header is None
    async with node.http() as http:
        assert (await http.get("/v1/health")).status_code == 200
        response = await http.get("/v1/health", headers={"Authorization": "whatever"})
        assert response.status_code == 200
    assert data_of(await _get(node, "/v1/security/posture"))["api_auth_header_enabled"] is False


async def _get(node: FakeNode, path: str) -> httpx.Response:
    async with node.http() as http:
        return await http.get(path)


async def test_set_auth_header_changes_what_the_node_expects(env: Env) -> None:
    node, http = env
    node.state.set_auth_header("rotated-0001")
    assert (await http.get("/v1/health")).status_code == 401
    ok = await http.get("/v1/health", headers={"Authorization": "rotated-0001"})
    assert ok.status_code == 200
    node.state.set_auth_header(None)
    assert (await http.get("/v1/health", headers={"Authorization": "x"})).status_code == 200


# ---------------------------------------------------------------------------
# routing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path", "allow"),
    [
        ("POST", "/v1/health", "GET"),
        ("DELETE", "/v1/health/ready", "GET"),
        ("PUT", "/v1/system/info", "GET"),
        ("POST", "/v1/stats/summary", "GET"),
        ("POST", "/v1/stats/users/active-ips", "GET"),
        ("POST", "/v1/stats/users", "GET"),
        ("DELETE", "/v1/users", "GET, POST"),
        ("PATCH", "/v1/users", "GET, POST"),
        ("PUT", "/v1/config", "GET, PATCH"),
        ("GET", "/v1/system/reload", "POST"),
        ("POST", "/v1/users/alice", "GET, PATCH, DELETE"),
        ("PUT", "/v1/users/alice", "GET, PATCH, DELETE"),
        ("GET", "/v1/users/alice/enable", "POST"),
        ("DELETE", "/v1/users/alice/disable", "POST"),
        ("GET", "/v1/users/alice/rotate-secret", "POST"),
    ],
)
async def test_wrong_method_is_405_with_allow(env: Env, method: str, path: str, allow: str) -> None:
    _node, http = env
    response = await http.request(method, path)
    assert response.status_code == 405
    assert response.headers["allow"] == allow
    assert error_of(response) == ("method_not_allowed", "Unsupported HTTP method for this route")


@pytest.mark.parametrize(
    "path",
    ["/", "/v1", "/v2/users", "/v1/nothing", "/v1/users/alice/unknown", "/v1/users/a/b/enable"],
)
async def test_unknown_routes_are_404_route_not_found(env: Env, path: str) -> None:
    _node, http = env
    response = await http.get(path)
    assert response.status_code == 404
    assert error_of(response) == ("not_found", "Route not found")


async def test_a_trailing_slash_is_trimmed(env: Env) -> None:
    _node, http = env
    assert (await http.get("/v1/users/")).status_code == 200
    assert (await http.get("/v1/users/alice/")).status_code == 200
    assert (await http.get("/v1/health/")).status_code == 200


async def test_stats_users_is_an_alias_of_users(env: Env) -> None:
    _node, http = env
    assert (await http.get("/v1/stats/users")).json()["data"] == (
        await http.get("/v1/users")
    ).json()["data"]


@pytest.mark.parametrize(
    "name", ["bad%20name", "a%2Fb", "%2E%2E", "x" * 65, "na$me", "a;b", "é", "a@b"]
)
@pytest.mark.parametrize("method", ["GET", "PATCH", "DELETE", "POST"])
async def test_a_bad_user_name_in_the_path_is_400_before_anything_else(
    env: Env, name: str, method: str
) -> None:
    node, http = env
    node.state.set_read_only(True)  # even read_only does not come first
    suffix = "/enable" if method == "POST" else ""
    response = await http.request(method, f"/v1/users/{name}{suffix}")
    assert response.status_code == 400
    assert error_of(response) == (
        "bad_request",
        "username must match [A-Za-z0-9_.-] and be 1..64 chars",
    )


async def test_valid_dotted_names_route_like_any_other(env: Env) -> None:
    _node, http = env
    await http.post("/v1/users", json={"username": "a.b-c_D", "secret": SECRET_C})
    assert (await http.get("/v1/users/a.b-c_D")).status_code == 200
    assert (await http.get("/v1/users/zzz")).status_code == 404


async def test_head_and_options_are_not_routes(env: Env) -> None:
    _node, http = env
    assert (await http.request("OPTIONS", "/v1/users")).status_code == 405
    assert (await http.request("HEAD", "/v1/users")).status_code == 405


# ---------------------------------------------------------------------------
# GET one user
# ---------------------------------------------------------------------------


async def test_get_one_user_and_404(env: Env) -> None:
    _node, http = env
    user = data_of(await http.get("/v1/users/alice"))
    assert user["username"] == "alice"
    missing = await http.get("/v1/users/nobody")
    assert missing.status_code == 404
    assert error_of(missing) == ("not_found", "User not found")


async def test_users_are_listed_sorted_by_name(fake_node: Callable[..., FakeNode]) -> None:
    node = fake_node("node-a", initial_users={"zed": SECRET_A, "Alice": SECRET_B, "bob": SECRET_C})
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        names = [u["username"] for u in data_of(await http.get("/v1/users"))]
    assert names == ["Alice", "bob", "zed"]


# ---------------------------------------------------------------------------
# POST /v1/users
# ---------------------------------------------------------------------------


async def test_create_answers_202_because_the_watcher_has_not_applied_it_yet(env: Env) -> None:
    node, http = env
    response = await http.post(
        "/v1/users",
        json={
            "username": "carol",
            "secret": SECRET_C,
            "expiration_rfc3339": "2026-12-31T20:59:00Z",
        },
    )
    # Measured against telemt 3.5.11: the answer is built right after the file write, before the
    # config watcher has applied it, so a create is always 202 with in_runtime=false ...
    assert response.status_code == 202
    data = data_of(response)
    assert list(data) == ["user", "secret"]
    assert data["secret"] == SECRET_C
    assert list(data["user"]) == USER_INFO_FIELDS
    assert data["user"]["in_runtime"] is False
    assert data["user"]["links"]["tls"] == [tls_link(SECRET_C)]
    assert response.json()["revision"] == node.state.revision
    # ... and the very next read sees the user in the runtime (no lag configured).
    assert data_of(await http.get("/v1/users/carol"))["in_runtime"] is True


async def test_with_an_instant_watcher_create_is_201(fake_node: Callable[..., FakeNode]) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, late_watcher=False)
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        created = await http.post("/v1/users", json={"username": "carol", "secret": SECRET_C})
        assert created.status_code == 201
        assert data_of(created)["user"]["in_runtime"] is True


async def test_create_generates_a_secret_when_none_is_given(env: Env) -> None:
    _node, http = env
    data = data_of(await http.post("/v1/users", json={"username": "carol"}))
    assert re.fullmatch(r"[0-9a-f]{32}", data["secret"])
    assert data["user"]["links"]["tls"] == [tls_link(data["secret"])]


async def test_create_twice_gives_distinct_generated_secrets(env: Env) -> None:
    _node, http = env
    first = data_of(await http.post("/v1/users", json={"username": "c1"}))["secret"]
    second = data_of(await http.post("/v1/users", json={"username": "c2"}))["secret"]
    assert first != second


async def test_create_duplicate_is_409_user_exists_and_changes_nothing(env: Env) -> None:
    node, http = env
    before = node.state.revision
    response = await http.post("/v1/users", json={"username": "alice", "secret": SECRET_C})
    assert response.status_code == 409
    assert error_of(response) == ("user_exists", "User already exists")
    assert node.state.revision == before
    assert node.state.secret_of("alice") == SECRET_A


async def test_create_with_enabled_false_stores_the_override(env: Env) -> None:
    node, http = env
    data = data_of(await http.post("/v1/users", json={"username": "carol", "enabled": False}))
    assert data["user"]["enabled"] is False
    assert node.state.persisted_snapshot()["access"]["user_enabled"] == {"carol": False}
    data = data_of(await http.post("/v1/users", json={"username": "dave", "enabled": True}))
    assert data["user"]["enabled"] is True
    assert "dave" not in node.state.persisted_snapshot()["access"]["user_enabled"]


async def test_create_with_limits(env: Env) -> None:
    node, http = env
    body = {
        "username": "carol",
        "secret": SECRET_C,
        "user_ad_tag": "0123456789abcdef0123456789abcdef",
        "max_tcp_conns": 16,
        "data_quota_bytes": 1000,
        "rate_limit_up_bps": 10,
        "rate_limit_down_bps": 20,
        "max_unique_ips": 2,
    }
    user = data_of(await http.post("/v1/users", json=body))["user"]
    assert user["user_ad_tag"] == "0123456789abcdef0123456789abcdef"
    assert user["max_tcp_conns"] == 16
    assert user["data_quota_bytes"] == 1000
    assert user["rate_limit_up_bps"] == 10
    assert user["rate_limit_down_bps"] == 20
    assert user["max_unique_ips"] == 2
    access = node.state.persisted_snapshot()["access"]
    assert access["user_rate_limits"]["carol"] == {"up_bps": 10, "down_bps": 20}


async def test_create_with_one_rate_limit_direction_stores_zero_for_the_other(env: Env) -> None:
    node, http = env
    user = data_of(
        await http.post("/v1/users", json={"username": "carol", "rate_limit_up_bps": 10})
    )["user"]
    assert user["rate_limit_up_bps"] == 10
    assert user["rate_limit_down_bps"] is None  # 0 means unlimited and is shown as null
    assert node.state.persisted_snapshot()["access"]["user_rate_limits"]["carol"] == {
        "up_bps": 10,
        "down_bps": 0,
    }


async def test_create_with_both_rate_limits_zero_fails_config_validation(env: Env) -> None:
    node, http = env
    before = node.state.revision
    for body in (
        {"username": "carol", "rate_limit_up_bps": 0},
        {"username": "carol", "rate_limit_up_bps": 0, "rate_limit_down_bps": 0},
    ):
        response = await http.post("/v1/users", json=body)
        assert response.status_code == 400
        assert error_of(response)[0] == "bad_request"
    assert node.state.revision == before


async def test_create_ignores_unknown_fields_and_null_options(env: Env) -> None:
    _node, http = env
    body = {"username": "carol", "secret": None, "enabled": None, "max_tcp_conns": None, "x": 1}
    assert (await http.post("/v1/users", json=body)).status_code == 202


CREATE_BAD_BODIES: list[tuple[str, Any, str]] = [
    ("empty username", {"username": ""}, "username must match [A-Za-z0-9_.-] and be 1..64 chars"),
    (
        "space in username",
        {"username": "a b"},
        "username must match [A-Za-z0-9_.-] and be 1..64 chars",
    ),
    (
        "long username",
        {"username": "x" * 65},
        "username must match [A-Za-z0-9_.-] and be 1..64 chars",
    ),
    (
        "slash in username",
        {"username": "a/b"},
        "username must match [A-Za-z0-9_.-] and be 1..64 chars",
    ),
    (
        "short secret",
        {"username": "c", "secret": "abc"},
        "secret must be exactly 32 hex characters",
    ),
    (
        "non-hex secret",
        {"username": "c", "secret": "z" * 32},
        "secret must be exactly 32 hex characters",
    ),
    (
        "long secret",
        {"username": "c", "secret": "a" * 33},
        "secret must be exactly 32 hex characters",
    ),
    ("empty secret", {"username": "c", "secret": ""}, "secret must be exactly 32 hex characters"),
    (
        "bad ad tag",
        {"username": "c", "user_ad_tag": "xyz"},
        "user_ad_tag must be exactly 32 hex characters",
    ),
    (
        "bad expiration",
        {"username": "c", "expiration_rfc3339": "soon"},
        "expiration_rfc3339 must be valid RFC3339",
    ),
    (
        "naive expiration",
        {"username": "c", "expiration_rfc3339": "2026-12-31T20:59:00"},
        "expiration_rfc3339 must be valid RFC3339",
    ),
    ("missing username", {"secret": SECRET_C}, "Invalid JSON body"),
    ("username not a string", {"username": 5}, "Invalid JSON body"),
    ("secret not a string", {"username": "c", "secret": 5}, "Invalid JSON body"),
    ("enabled not a bool", {"username": "c", "enabled": "no"}, "Invalid JSON body"),
    ("enabled int", {"username": "c", "enabled": 0}, "Invalid JSON body"),
    ("negative limit", {"username": "c", "max_tcp_conns": -1}, "Invalid JSON body"),
    ("float limit", {"username": "c", "max_unique_ips": 1.5}, "Invalid JSON body"),
    ("bool limit", {"username": "c", "data_quota_bytes": True}, "Invalid JSON body"),
    ("string limit", {"username": "c", "rate_limit_up_bps": "5"}, "Invalid JSON body"),
    ("too big limit", {"username": "c", "max_tcp_conns": 2**64}, "Invalid JSON body"),
    ("a list", [1, 2], "Invalid JSON body"),
    ("a string", "alice", "Invalid JSON body"),
    ("null", None, "Invalid JSON body"),
]


@pytest.mark.parametrize(
    ("body", "message"),
    [case[1:] for case in CREATE_BAD_BODIES],
    ids=[case[0] for case in CREATE_BAD_BODIES],
)
async def test_create_validation_errors_are_400_and_change_nothing(
    env: Env, body: Any, message: str
) -> None:
    node, http = env
    before = node.state.revision
    response = await http.post("/v1/users", json=body)
    assert response.status_code == 400
    assert error_of(response) == ("bad_request", message)
    assert node.state.revision == before
    assert node.state.usernames == ["alice", "bob"]


@pytest.mark.parametrize("content", [b"", b"{", b"not json", b"{'a': 1}", b'{"username": "c",}'])
async def test_create_with_an_unparsable_body_is_400(env: Env, content: bytes) -> None:
    _node, http = env
    response = await http.post("/v1/users", content=content)
    assert response.status_code == 400
    assert error_of(response) == ("bad_request", "Invalid JSON body")


async def test_content_type_is_not_required(env: Env) -> None:
    _node, http = env
    response = await http.post(
        "/v1/users",
        content=json.dumps({"username": "carol"}).encode(),
        headers={"Content-Type": ""},
    )
    assert response.status_code == 202


async def test_create_checks_username_before_secret_before_expiration(env: Env) -> None:
    _node, http = env
    body = {"username": "a b", "secret": "bad", "expiration_rfc3339": "soon"}
    assert error_of(await http.post("/v1/users", json=body))[1].startswith("username")
    body = {"username": "ok", "secret": "bad", "expiration_rfc3339": "soon"}
    assert error_of(await http.post("/v1/users", json=body))[1].startswith("secret")
    body = {"username": "ok", "expiration_rfc3339": "soon", "user_ad_tag": "bad"}
    assert error_of(await http.post("/v1/users", json=body))[1].startswith("user_ad_tag")


async def test_create_validates_before_reporting_a_duplicate(env: Env) -> None:
    _node, http = env
    response = await http.post("/v1/users", json={"username": "alice", "secret": "bad"})
    assert response.status_code == 400


async def test_create_over_the_body_limit_is_413(fake_node: Callable[..., FakeNode]) -> None:
    node = fake_node("node-a", body_limit=50, initial_users={"alice": SECRET_A})
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        response = await http.post("/v1/users", json={"username": "c" * 60})
        assert response.status_code == 413
        assert error_of(response) == ("payload_too_large", "Body exceeds 50 bytes")
        assert (await http.post("/v1/users", json={"username": "ok"})).status_code == 202


async def test_create_with_a_stale_if_match_is_a_revision_conflict(env: Env) -> None:
    node, http = env
    before = node.state.revision
    stale = await http.post("/v1/users", json={"username": "carol"}, headers={"If-Match": "0" * 64})
    assert stale.status_code == 409
    assert error_of(stale) == ("revision_conflict", "Config revision mismatch")
    assert node.state.revision == before
    for index, form in enumerate(("{rev}", '"{rev}"', "  {rev}  ")):
        header = form.format(rev=node.state.revision)
        response = await http.post(
            "/v1/users", json={"username": f"u{index}"}, headers={"If-Match": header}
        )
        assert response.status_code == 202


async def test_if_match_with_an_empty_value_is_ignored(env: Env) -> None:
    _node, http = env
    response = await http.post("/v1/users", json={"username": "carol"}, headers={"If-Match": "  "})
    assert response.status_code == 202


# ---------------------------------------------------------------------------
# expiration formats
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sent", "returned", "stored"),
    [
        ("2026-12-31T20:59:00Z", "2026-12-31T20:59:00+00:00", "2026-12-31T20:59:00Z"),
        ("2026-12-31T20:59:00+00:00", "2026-12-31T20:59:00+00:00", "2026-12-31T20:59:00Z"),
        ("2026-12-31T23:59:00+03:00", "2026-12-31T20:59:00+00:00", "2026-12-31T20:59:00Z"),
        ("2026-12-31T17:59:00-03:00", "2026-12-31T20:59:00+00:00", "2026-12-31T20:59:00Z"),
        # chrono keeps the fraction and prints it as AutoSi: 3, 6 or 9 digits, none when zero
        ("2026-12-31T20:59:00.750Z", "2026-12-31T20:59:00.750+00:00", "2026-12-31T20:59:00.750Z"),
        ("2026-12-31T20:59:00.5Z", "2026-12-31T20:59:00.500+00:00", "2026-12-31T20:59:00.500Z"),
        (
            "2026-12-31T20:59:00.123456Z",
            "2026-12-31T20:59:00.123456+00:00",
            "2026-12-31T20:59:00.123456Z",
        ),
        (
            "2026-12-31T20:59:00.123456789Z",
            "2026-12-31T20:59:00.123456789+00:00",
            "2026-12-31T20:59:00.123456789Z",
        ),
        (
            "2026-12-31T20:59:00.1234567890123Z",  # digits beyond nanoseconds are dropped
            "2026-12-31T20:59:00.123456789+00:00",
            "2026-12-31T20:59:00.123456789Z",
        ),
        ("2026-12-31T20:59:00.000Z", "2026-12-31T20:59:00+00:00", "2026-12-31T20:59:00Z"),
        (
            "2026-12-31T23:59:00.25+03:00",
            "2026-12-31T20:59:00.250+00:00",
            "2026-12-31T20:59:00.250Z",
        ),
        ("2026-12-31t20:59:00z", "2026-12-31T20:59:00+00:00", "2026-12-31T20:59:00Z"),
        ("2026-12-31 20:59:00Z", "2026-12-31T20:59:00+00:00", "2026-12-31T20:59:00Z"),
    ],
)
async def test_expiration_is_returned_as_plus_00_00_and_stored_as_z(
    env: Env, sent: str, returned: str, stored: str
) -> None:
    node, http = env
    user = data_of(
        await http.post("/v1/users", json={"username": "carol", "expiration_rfc3339": sent})
    )["user"]
    assert user["expiration_rfc3339"] == returned
    assert node.state.persisted_snapshot()["access"]["user_expirations"] == {"carol": stored}
    listed = [u for u in data_of(await http.get("/v1/users")) if u["username"] == "carol"]
    assert listed[0]["expiration_rfc3339"] == returned


# ---------------------------------------------------------------------------
# PATCH: JSON Merge Patch
# ---------------------------------------------------------------------------


async def full_user(http: httpx.AsyncClient, name: str = "carol") -> dict[str, Any]:
    body = {
        "username": name,
        "secret": SECRET_C,
        "user_ad_tag": "0123456789abcdef0123456789abcdef",
        "max_tcp_conns": 16,
        "expiration_rfc3339": "2026-12-31T20:59:00Z",
        "data_quota_bytes": 1000,
        "rate_limit_up_bps": 10,
        "rate_limit_down_bps": 20,
        "max_unique_ips": 2,
    }
    return data_of(await http.post("/v1/users", json=body))["user"]  # type: ignore[no-any-return]


async def patch(http: httpx.AsyncClient, body: Any, name: str = "carol") -> httpx.Response:
    return await http.patch(f"/v1/users/{name}", json=body)


async def test_an_empty_patch_changes_nothing_and_keeps_the_revision(env: Env) -> None:
    node, http = env
    await full_user(http)
    before = node.state.revision
    count = node.state.config_reload_count
    response = await patch(http, {})
    assert response.status_code == 200
    assert response.json()["revision"] == before
    assert node.state.config_reload_count == count


async def test_patching_a_field_to_its_current_value_keeps_the_revision(env: Env) -> None:
    node, http = env
    await full_user(http)
    before = node.state.revision
    count = node.state.config_reload_count
    await patch(http, {"max_tcp_conns": 16, "secret": SECRET_C, "enabled": True})
    assert node.state.revision == before
    assert node.state.config_reload_count == count


@pytest.mark.parametrize(
    ("field", "value", "view_field", "shown"),
    [
        ("max_tcp_conns", 5, "max_tcp_conns", 5),
        ("max_unique_ips", 7, "max_unique_ips", 7),
        ("data_quota_bytes", 99, "data_quota_bytes", 99),
        ("user_ad_tag", "ffffffffffffffffffffffffffffffff", "user_ad_tag", "f" * 32),
        ("rate_limit_up_bps", 77, "rate_limit_up_bps", 77),
        ("rate_limit_down_bps", 88, "rate_limit_down_bps", 88),
        (
            "expiration_rfc3339",
            "2027-01-01T20:59:00Z",
            "expiration_rfc3339",
            "2027-01-01T20:59:00+00:00",
        ),
    ],
)
async def test_patch_sets_a_value(
    env: Env, field: str, value: Any, view_field: str, shown: Any
) -> None:
    node, http = env
    await full_user(http)
    before = node.state.revision
    response = await patch(http, {field: value})
    assert response.status_code == 200
    assert data_of(response)[view_field] == shown
    assert node.state.revision != before


@pytest.mark.parametrize(
    "field",
    [
        "max_tcp_conns",
        "max_unique_ips",
        "data_quota_bytes",
        "user_ad_tag",
        "expiration_rfc3339",
    ],
)
async def test_patch_null_clears_the_entry(env: Env, field: str) -> None:
    node, http = env
    await full_user(http)
    before = node.state.revision
    response = await patch(http, {field: None})
    assert data_of(response)[field] is None
    assert node.state.revision != before
    # the other fields are untouched
    shown = data_of(await http.get("/v1/users/carol"))
    for other in ("max_tcp_conns", "max_unique_ips", "data_quota_bytes", "user_ad_tag"):
        if other != field:
            assert shown[other] is not None


async def test_patch_zero_is_a_value_not_a_removal(env: Env) -> None:
    node, http = env
    await full_user(http)
    shown = data_of(
        await patch(http, {"max_tcp_conns": 0, "max_unique_ips": 0, "data_quota_bytes": 0})
    )
    assert shown["max_tcp_conns"] is None  # 0 falls through to the (zero) global value
    assert shown["max_unique_ips"] is None
    assert shown["data_quota_bytes"] == 0  # quota 0 is shown as stored
    access = node.state.persisted_snapshot()["access"]
    assert access["user_max_tcp_conns"]["carol"] == 0
    assert access["user_max_unique_ips"]["carol"] == 0


@pytest.mark.parametrize(
    ("patch_body", "expected_up", "expected_down", "stored"),
    [
        ({"rate_limit_up_bps": None}, None, 20, {"up_bps": 0, "down_bps": 20}),
        ({"rate_limit_down_bps": None}, 10, None, {"up_bps": 10, "down_bps": 0}),
        ({"rate_limit_up_bps": 0}, None, 20, {"up_bps": 0, "down_bps": 20}),
        ({"rate_limit_up_bps": 5, "rate_limit_down_bps": 6}, 5, 6, {"up_bps": 5, "down_bps": 6}),
        ({"rate_limit_up_bps": None, "rate_limit_down_bps": None}, None, None, None),
        ({"rate_limit_up_bps": 0, "rate_limit_down_bps": 0}, None, None, None),
    ],
)
async def test_patch_rate_limits_are_two_directions_of_one_entry(
    env: Env,
    patch_body: dict[str, Any],
    expected_up: int | None,
    expected_down: int | None,
    stored: dict[str, int] | None,
) -> None:
    node, http = env
    await full_user(http)
    shown = data_of(await patch(http, patch_body))
    assert shown["rate_limit_up_bps"] == expected_up
    assert shown["rate_limit_down_bps"] == expected_down
    table = node.state.persisted_snapshot()["access"]["user_rate_limits"]
    if stored is None:
        assert "carol" not in table  # an entry with both directions 0 is removed
    else:
        assert table["carol"] == stored


@pytest.mark.parametrize(
    ("value", "enabled_after"),
    [(False, False), (True, True), (None, True)],
)
async def test_patch_enabled_semantics(env: Env, value: bool | None, enabled_after: bool) -> None:
    node, http = env
    await http.post("/v1/users/alice/disable")
    assert data_of(await http.get("/v1/users/alice"))["enabled"] is False
    shown = data_of(await patch(http, {"enabled": value}, name="alice"))
    assert shown["enabled"] is enabled_after
    overrides = node.state.persisted_snapshot()["access"]["user_enabled"]
    assert ("alice" in overrides) is (not enabled_after)


async def test_patch_enabled_false_from_enabled(env: Env) -> None:
    node, http = env
    assert data_of(await patch(http, {"enabled": False}, name="alice"))["enabled"] is False
    assert node.state.persisted_snapshot()["access"]["user_enabled"] == {"alice": False}


async def test_patch_secret_null_means_unchanged_and_a_value_replaces_it(env: Env) -> None:
    node, http = env
    await patch(http, {"secret": None}, name="alice")
    assert node.state.secret_of("alice") == SECRET_A
    shown = data_of(await patch(http, {"secret": SECRET_C}, name="alice"))
    assert node.state.secret_of("alice") == SECRET_C
    assert shown["links"]["tls"] == [tls_link(SECRET_C)]


async def test_patch_secret_keeps_the_case_it_was_given_in(env: Env) -> None:
    node, http = env
    shown = data_of(await patch(http, {"secret": SECRET_C.upper()}, name="alice"))
    assert node.state.secret_of("alice") == SECRET_C.upper()
    assert SECRET_C.upper() in shown["links"]["tls"][0]


PATCH_BAD_BODIES: list[tuple[str, Any, str]] = [
    ("short secret", {"secret": "abc"}, "secret must be exactly 32 hex characters"),
    ("bad ad tag", {"user_ad_tag": "xyz"}, "user_ad_tag must be exactly 32 hex characters"),
    ("bad expiration", {"expiration_rfc3339": "soon"}, "expiration_rfc3339 must be valid RFC3339"),
    ("secret type", {"secret": 5}, "Invalid JSON body"),
    ("enabled type", {"enabled": "no"}, "Invalid JSON body"),
    ("enabled int", {"enabled": 1}, "Invalid JSON body"),
    ("negative", {"max_tcp_conns": -1}, "Invalid JSON body"),
    ("float", {"max_unique_ips": 2.5}, "Invalid JSON body"),
    ("bool as int", {"data_quota_bytes": True}, "Invalid JSON body"),
    ("string as int", {"rate_limit_up_bps": "1"}, "Invalid JSON body"),
    ("expiration type", {"expiration_rfc3339": 5}, "Invalid JSON body"),
    ("a list", [], "Invalid JSON body"),
    ("null body", None, "Invalid JSON body"),
]


@pytest.mark.parametrize(
    ("body", "message"),
    [case[1:] for case in PATCH_BAD_BODIES],
    ids=[case[0] for case in PATCH_BAD_BODIES],
)
async def test_patch_validation_errors_are_400_and_change_nothing(
    env: Env, body: Any, message: str
) -> None:
    node, http = env
    before = node.state.revision
    response = await patch(http, body, name="alice")
    assert response.status_code == 400
    assert error_of(response) == ("bad_request", message)
    assert node.state.revision == before


async def test_patch_ignores_unknown_fields(env: Env) -> None:
    _node, http = env
    assert (await patch(http, {"nonsense": 1, "username": "x"}, name="alice")).status_code == 200


async def test_patch_unknown_user_is_404_after_validation(env: Env) -> None:
    _node, http = env
    missing = await patch(http, {"enabled": False}, name="nobody")
    assert missing.status_code == 404
    assert error_of(missing) == ("not_found", "User not found")
    invalid = await patch(http, {"secret": "bad"}, name="nobody")
    assert invalid.status_code == 400  # body validation comes first


async def test_patch_with_an_unparsable_body_is_400(env: Env) -> None:
    _node, http = env
    for content in (b"", b"{", b"nope"):
        response = await http.patch("/v1/users/alice", content=content)
        assert response.status_code == 400
        assert error_of(response) == ("bad_request", "Invalid JSON body")


async def test_patch_with_if_match(env: Env) -> None:
    node, http = env
    stale = await http.patch("/v1/users/alice", json={"enabled": False}, headers={"If-Match": "x"})
    assert stale.status_code == 409
    assert error_of(stale)[0] == "revision_conflict"
    fresh = await http.patch(
        "/v1/users/alice", json={"enabled": False}, headers={"If-Match": node.state.revision}
    )
    assert fresh.status_code == 200


# ---------------------------------------------------------------------------
# enable / disable
# ---------------------------------------------------------------------------


async def test_disable_and_enable_answer_with_the_user(env: Env) -> None:
    node, http = env
    off = await http.post("/v1/users/alice/disable")
    assert off.status_code == 200
    assert list(data_of(off)) == USER_INFO_FIELDS
    assert data_of(off)["enabled"] is False
    assert node.state.persisted_snapshot()["access"]["user_enabled"] == {"alice": False}
    on = await http.post("/v1/users/alice/enable")
    assert data_of(on)["enabled"] is True
    assert node.state.persisted_snapshot()["access"]["user_enabled"] == {}


async def test_enable_and_disable_ignore_a_body_and_content_type(env: Env) -> None:
    _node, http = env
    response = await http.post(
        "/v1/users/alice/disable", content=b"garbage{", headers={"Content-Type": "text/plain"}
    )
    assert response.status_code == 200


async def test_disable_twice_is_idempotent_and_keeps_the_revision(env: Env) -> None:
    node, http = env
    await http.post("/v1/users/alice/disable")
    revision = node.state.revision
    count = node.state.config_reload_count
    again = await http.post("/v1/users/alice/disable")
    assert again.status_code == 200
    assert node.state.revision == revision
    assert node.state.config_reload_count == count
    enabled = await http.post("/v1/users/bob/enable")  # already enabled
    assert enabled.status_code == 200
    assert node.state.revision == revision


@pytest.mark.parametrize("action", ["enable", "disable"])
async def test_enable_disable_unknown_user_is_404(env: Env, action: str) -> None:
    _node, http = env
    response = await http.post(f"/v1/users/nobody/{action}")
    assert response.status_code == 404
    assert error_of(response) == ("not_found", "User not found")


@pytest.mark.parametrize("action", ["reset-quota", "rotate-secret"])
async def test_actions_that_are_not_emulated_say_route_not_found(env: Env, action: str) -> None:
    _node, http = env
    response = await http.post(f"/v1/users/alice/{action}")
    assert response.status_code == 404
    assert error_of(response) == ("not_found", "Route not found")


# ---------------------------------------------------------------------------
# DELETE
# ---------------------------------------------------------------------------


async def test_delete_removes_the_user_and_every_table_entry(env: Env) -> None:
    node, http = env
    await full_user(http)
    await http.post("/v1/users/carol/disable")
    response = await http.delete("/v1/users/carol")
    # telemt answers while its runtime still holds the user: 202 with in_runtime=true
    assert response.status_code == 202
    assert response.json()["data"] == {"username": "carol", "in_runtime": True}
    assert list(response.json()["data"]) == ["username", "in_runtime"]
    snapshot = node.state.persisted_snapshot()["access"]
    for table in snapshot.values():
        assert "carol" not in table
    assert (await http.get("/v1/users/carol")).status_code == 404


async def test_delete_unknown_user_is_404(env: Env) -> None:
    _node, http = env
    response = await http.delete("/v1/users/nobody")
    assert response.status_code == 404
    assert error_of(response) == ("not_found", "User not found")


async def test_delete_the_last_user_is_409(env: Env) -> None:
    node, http = env
    assert (await http.delete("/v1/users/bob")).status_code == 202
    before = node.state.revision
    response = await http.delete("/v1/users/alice")
    assert response.status_code == 409
    assert error_of(response) == ("last_user_forbidden", "Cannot delete the last configured user")
    assert node.state.usernames == ["alice"]
    assert node.state.revision == before


async def test_not_found_wins_over_last_user_forbidden(env: Env) -> None:
    _node, http = env
    await http.delete("/v1/users/bob")
    assert (await http.delete("/v1/users/nobody")).status_code == 404


async def test_a_deleted_name_can_be_created_again_with_a_new_secret(env: Env) -> None:
    node, http = env
    await http.delete("/v1/users/bob")
    created = await http.post("/v1/users", json={"username": "bob", "secret": SECRET_C})
    assert created.status_code == 202
    assert node.state.secret_of("bob") == SECRET_C


# ---------------------------------------------------------------------------
# 202 and the runtime lag
# ---------------------------------------------------------------------------


async def test_with_a_lag_create_is_202_and_not_yet_in_runtime(
    fake_node: Callable[..., FakeNode],
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, runtime_lag_seconds=3)
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        created = await http.post("/v1/users", json={"username": "carol", "secret": SECRET_C})
        assert created.status_code == 202
        assert data_of(created)["user"]["in_runtime"] is False
        assert data_of(await http.get("/v1/users/carol"))["in_runtime"] is False
        assert data_of(await http.get("/v1/users/alice"))["in_runtime"] is True
        node.state.clock.advance(2)
        assert data_of(await http.get("/v1/users/carol"))["in_runtime"] is False
        node.state.clock.advance(1)
        assert data_of(await http.get("/v1/users/carol"))["in_runtime"] is True


async def test_patch_enable_disable_are_202_while_the_user_is_not_in_runtime(
    fake_node: Callable[..., FakeNode],
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, runtime_lag_seconds=10)
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        await http.post("/v1/users", json={"username": "carol", "secret": SECRET_C})
        assert (await http.patch("/v1/users/carol", json={"max_tcp_conns": 3})).status_code == 202
        assert (await http.post("/v1/users/carol/disable")).status_code == 202
        assert (await http.post("/v1/users/carol/enable")).status_code == 202
        # an old user is in the runtime: 200
        assert (await http.patch("/v1/users/alice", json={"max_tcp_conns": 3})).status_code == 200
        node.state.clock.advance(10)
        assert (await http.patch("/v1/users/carol", json={"max_tcp_conns": 4})).status_code == 200


async def test_delete_is_202_while_the_runtime_still_has_the_user(
    fake_node: Callable[..., FakeNode],
) -> None:
    node = fake_node(
        "node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B}, runtime_lag_seconds=5
    )
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        response = await http.delete("/v1/users/bob")
        assert response.status_code == 202
        assert response.json()["data"] == {"username": "bob", "in_runtime": True}
        assert (await http.get("/v1/users/bob")).status_code == 404  # gone from disk at once
        assert [
            u["username"] for u in (await http.get("/v1/stats/users/active-ips")).json()["data"]
        ] == []
        node.state.clock.advance(5)
        assert node.state.runtime_usernames() == ["alice"]


async def test_set_runtime_lag_applies_to_later_writes_only(
    fake_node: Callable[..., FakeNode],
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, late_watcher=False)
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        assert (await http.post("/v1/users", json={"username": "c1"})).status_code == 201
        node.state.set_runtime_lag(60)
        assert (await http.post("/v1/users", json={"username": "c2"})).status_code == 202
        assert data_of(await http.get("/v1/users/c1"))["in_runtime"] is True
        node.state.set_runtime_lag(0)
        assert (await http.post("/v1/users", json={"username": "c3"})).status_code == 201
        assert data_of(await http.get("/v1/users/c2"))["in_runtime"] is False


# ---------------------------------------------------------------------------
# links
# ---------------------------------------------------------------------------


async def test_links_for_several_hosts_and_domains_follow_users_links_rs(
    fake_node: Callable[..., FakeNode],
) -> None:
    node = fake_node(
        "node-a",
        initial_users={"alice": SECRET_A},
        tls_domain="tls.example.com",
        tls_domains=["cdn.example.org", "tls.example.com", ""],
        link_hosts=["203.0.113.10", "node.example.net"],
        link_port=8443,
        modes=(True, True, True),
    )
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        links = data_of(await http.get("/v1/users/alice"))["links"]
    base10 = "tg://proxy?server=203.0.113.10&port=8443&secret="
    base_n = "tg://proxy?server=node.example.net&port=8443&secret="
    assert links["classic"] == [base10 + SECRET_A, base_n + SECRET_A]
    assert links["secure"] == [base10 + "dd" + SECRET_A, base_n + "dd" + SECRET_A]
    assert links["tls"] == [
        f"{base10}ee{SECRET_A}{TLS_HEX}",
        f"{base10}ee{SECRET_A}{CDN_HEX}",
        f"{base_n}ee{SECRET_A}{TLS_HEX}",
        f"{base_n}ee{SECRET_A}{CDN_HEX}",
    ]
    assert links["tls_domains"] == [
        {"domain": "cdn.example.org", "link": f"{base10}ee{SECRET_A}{CDN_HEX}"},
        {"domain": "cdn.example.org", "link": f"{base_n}ee{SECRET_A}{CDN_HEX}"},
    ]


async def test_links_default_to_fake_tls_only(env: Env) -> None:
    _node, http = env
    links = data_of(await http.get("/v1/users/alice"))["links"]
    assert links["classic"] == []
    assert links["secure"] == []
    assert links["tls"] == [tls_link()]
    assert links["tls_domains"] == []


async def test_links_are_empty_when_tls_mode_is_off(fake_node: Callable[..., FakeNode]) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, modes=(True, False, False))
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        links = data_of(await http.get("/v1/users/alice"))["links"]
    assert links["tls"] == []
    assert links["classic"] == [f"tg://proxy?server=203.0.113.10&port=443&secret={SECRET_A}"]


async def test_links_keep_the_case_of_the_stored_secret(env: Env) -> None:
    _node, http = env
    await http.post("/v1/users", json={"username": "carol", "secret": SECRET_C.upper()})
    links = data_of(await http.get("/v1/users/carol"))["links"]
    assert links["tls"] == [tls_link(SECRET_C.upper())]


async def test_changing_the_tls_domain_changes_every_link(env: Env) -> None:
    node, http = env
    node.state.set_tls_domains("cdn.example.org", ["tls.example.com"])
    links = data_of(await http.get("/v1/users/alice"))["links"]
    assert links["tls"] == [tls_link(hex_domain=CDN_HEX), tls_link(hex_domain=TLS_HEX)]
    assert links["tls_domains"] == [
        {"domain": "tls.example.com", "link": tls_link(hex_domain=TLS_HEX)}
    ]


# ---------------------------------------------------------------------------
# statistics in the views
# ---------------------------------------------------------------------------


async def test_active_ips_endpoint_lists_only_users_with_ips_sorted(env: Env) -> None:
    node, http = env
    assert data_of(await http.get("/v1/stats/users/active-ips")) == []
    node.state.set_active_ips("bob", ["198.51.100.7", "2001:db8::1", "198.51.100.2"])
    node.state.set_active_ips("alice", ["203.0.113.5"])
    data = data_of(await http.get("/v1/stats/users/active-ips"))
    assert data == [
        {"username": "alice", "active_ips": ["203.0.113.5"]},
        {"username": "bob", "active_ips": ["198.51.100.2", "198.51.100.7", "2001:db8::1"]},
    ]
    assert list(data[0]) == ["username", "active_ips"]


async def test_user_view_carries_the_driven_statistics(env: Env) -> None:
    node, http = env
    node.state.set_active_ips("alice", ["203.0.113.5", "198.51.100.7"], connections=5)
    node.state.add_traffic("alice", 1234)
    user = data_of(await http.get("/v1/users/alice"))
    assert user["current_connections"] == 5
    assert user["active_unique_ips"] == 2
    assert user["active_unique_ips_list"] == ["198.51.100.7", "203.0.113.5"]
    assert user["recent_unique_ips"] == 2
    assert user["total_octets"] == 1234
    assert data_of(await http.get("/v1/users/bob"))["total_octets"] == 0


async def test_global_limits_show_through_as_if_they_were_per_user(
    fake_node: Callable[..., FakeNode],
) -> None:
    node = fake_node(
        "node-a",
        initial_users={"alice": SECRET_A},
        global_max_tcp_conns=100,
        global_max_unique_ips=5,
    )
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        user = data_of(await http.get("/v1/users/alice"))
        assert (user["max_tcp_conns"], user["max_unique_ips"]) == (100, 5)
        patched = data_of(await http.patch("/v1/users/alice", json={"max_unique_ips": 2}))
        assert patched["max_unique_ips"] == 2
        zero = data_of(await http.patch("/v1/users/alice", json={"max_unique_ips": 0}))
        assert zero["max_unique_ips"] == 5  # a per-user 0 falls through to the global value
        cleared = data_of(await http.patch("/v1/users/alice", json={"max_unique_ips": None}))
        assert cleared["max_unique_ips"] == 5


# ---------------------------------------------------------------------------
# GET /v1/config and the calls the panel must never make
# ---------------------------------------------------------------------------


async def test_get_config_returns_the_editable_sections_and_never_access(env: Env) -> None:
    node, http = env
    config = data_of(await http.get("/v1/config"))
    assert set(config) == {"general", "timeouts", "censorship", "upstreams", "dc_overrides", "web"}
    assert "access" not in config
    assert config["censorship"]["tls_domain"] == "tls.example.com"
    assert config["censorship"]["tls_domains"] == []
    node.state.set_tls_domains("cdn.example.org", ["a.example"])
    config = data_of(await http.get("/v1/config"))
    assert config["censorship"]["tls_domain"] == "cdn.example.org"
    assert config["censorship"]["tls_domains"] == ["a.example"]


async def test_set_config_section_changes_the_revision(env: Env) -> None:
    node, http = env
    before = node.state.revision
    node.state.set_config_section("web", {"enabled": True})
    assert node.state.revision != before
    assert data_of(await http.get("/v1/config"))["web"] == {"enabled": True}


async def test_patch_config_fails_like_a_root_owned_telemt_toml(env: Env) -> None:
    node, http = env
    before = node.state.revision
    response = await http.patch("/v1/config", json={"general": {"log_level": "debug"}})
    assert response.status_code == 500
    assert error_of(response)[0] == "internal_error"
    assert node.state.revision == before
    assert ("PATCH", "/v1/config") in [(r.method, r.path) for r in node.requests]


async def test_reload_is_accepted_and_resets_the_stats_generation(env: Env) -> None:
    node, http = env
    node.state.add_traffic("alice", 500)
    node.state.set_active_ips("alice", ["203.0.113.5"])
    started = node.state.process_started_at
    response = await http.post("/v1/system/reload")
    assert response.status_code == 202
    assert node.state.config_reload_count == 1
    assert node.state.process_started_at == started
    user = data_of(await http.get("/v1/users/alice"))
    assert user["total_octets"] == 0  # per-generation stats are rebuilt
    assert user["active_unique_ips_list"] == ["203.0.113.5"]  # the IP tracker is carried over


# ---------------------------------------------------------------------------
# read_only, the request log
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/v1/users", {"username": "carol"}),
        ("PATCH", "/v1/users/alice", {"enabled": False}),
        ("DELETE", "/v1/users/bob", None),
        ("POST", "/v1/users/alice/disable", None),
        ("POST", "/v1/users/alice/enable", None),
        ("PATCH", "/v1/config", {}),
        ("POST", "/v1/system/reload", None),
    ],
)
async def test_read_only_blocks_every_mutation_with_403(
    env: Env, method: str, path: str, body: Any
) -> None:
    node, http = env
    node.state.set_read_only(True)
    before = node.state.revision
    response = await http.request(method, path, json=body)
    assert response.status_code == 403
    assert error_of(response) == ("read_only", "API runs in read-only mode")
    assert node.state.revision == before
    assert node.state.usernames == ["alice", "bob"]
    assert data_of(await http.get("/v1/health"))["read_only"] is True
    assert data_of(await http.get("/v1/security/posture"))["api_read_only"] is True
    assert (await http.get("/v1/users")).status_code == 200  # reads still work


async def test_read_only_wins_over_an_unparsable_body(env: Env) -> None:
    node, http = env
    node.state.set_read_only(True)
    assert (await http.post("/v1/users", content=b"{")).status_code == 403
    assert (await http.patch("/v1/users/alice", content=b"{")).status_code == 403


async def test_the_request_log_records_what_the_application_saw(env: Env) -> None:
    node, http = env
    await http.get("/v1/health")
    await http.post("/v1/users", json={"username": "carol"}, headers={"If-Match": "abc"})
    await http.get("/nope")
    log = [(r.method, r.path, r.status) for r in node.requests]
    assert log == [("GET", "/v1/health", 200), ("POST", "/v1/users", 409), ("GET", "/nope", 404)]
    assert node.requests[1].json == {"username": "carol"}
    assert node.requests[1].if_match == "abc"
    assert node.requests[0].authorization == node.auth_header
    assert node.requests[0].json is None
