# ruff: noqa: F401, F811  (fixtures are imported and used as parameters)
"""TelemtClient against the fake telemt with failures injected: every error class of design 5.4,
per endpoint and per phase, and the "applied but the answer was lost" cases the reconciler must
survive (idempotency, design 5.3).
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from mtpanel.telemt import (
    CONFLICT_IMMEDIATE_RETRIES,
    ClientTimeouts,
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    TelemtServerError,
    TelemtTransportError,
    UserLimits,
    is_retryable,
    retry_delay,
)
from tests.integration.fake_telemt import SECRET_A, SECRET_B, SECRET_C
from tests.integration.fake_telemt.failures import FailurePlan
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode

Factory = Callable[..., FakeNode]


def mid() -> float:
    return 0.5


# kind, how to inject, expected class, status, code, did the application see the request?
INJECTIONS: list[
    tuple[str, Callable[[FailurePlan], object], type[TelemtError], int | None, str | None, bool]
] = [
    ("down", lambda f: f.down(), TelemtTransportError, None, None, False),
    ("connect timeout", lambda f: f.connect_timeout(), TelemtTransportError, None, None, False),
    ("drop before", lambda f: f.drop(), TelemtTransportError, None, None, False),
    ("drop after", lambda f: f.drop(when="after"), TelemtTransportError, None, None, True),
    ("reset mid body", lambda f: f.reset_mid_body(), TelemtTransportError, None, None, True),
    ("500", lambda f: f.http_error(500), TelemtServerError, 500, "internal_error", False),
    (
        "503",
        lambda f: f.http_error(503, "maestro_unavailable"),
        TelemtServerError,
        503,
        "maestro_unavailable",
        False,
    ),
    (
        "502 html",
        lambda f: f.raw_response(502, b"<h1>Bad Gateway</h1>"),
        TelemtServerError,
        502,
        None,
        False,
    ),
    (
        "empty 200 (gray_action=200)",
        lambda f: f.raw_response(),
        TelemtServerError,
        200,
        None,
        False,
    ),
    ("truncated json", lambda f: f.truncated_json(), TelemtServerError, 200, None, True),
    ("no data", lambda f: f.wrong_shape("data"), TelemtServerError, 200, None, True),
    ("no revision", lambda f: f.wrong_shape("revision"), TelemtServerError, 200, None, True),
    ("ok false", lambda f: f.wrong_shape("ok"), TelemtServerError, 200, None, True),
    ("redirect", lambda f: f.redirect(), TelemtServerError, 302, None, False),
    (
        "409 reload_in_progress",
        lambda f: f.http_error(409, "reload_in_progress"),
        TelemtServerError,
        409,
        "reload_in_progress",
        False,
    ),
    (
        "429",
        lambda f: f.http_error(429, "rate_limited"),
        TelemtServerError,
        429,
        "rate_limited",
        False,
    ),
    ("408", lambda f: f.http_error(408, "timeout"), TelemtServerError, 408, "timeout", False),
    ("401", lambda f: f.unauthorized(), TelemtAuthError, 401, "unauthorized", False),
    ("403", lambda f: f.forbidden(), TelemtAuthError, 403, "forbidden", False),
    ("403 read_only", lambda f: f.forbidden("read_only"), TelemtAuthError, 403, "read_only", False),
    (
        "400",
        lambda f: f.http_error(400, "bad_request"),
        TelemtBadRequest,
        400,
        "bad_request",
        False,
    ),
    (
        "405",
        lambda f: f.http_error(405, "method_not_allowed"),
        TelemtBadRequest,
        405,
        "method_not_allowed",
        False,
    ),
    (
        "413",
        lambda f: f.http_error(413, "payload_too_large"),
        TelemtBadRequest,
        413,
        "payload_too_large",
        False,
    ),
    (
        "409 revision_conflict",
        lambda f: f.conflict(),
        TelemtConflict,
        409,
        "revision_conflict",
        False,
    ),
    (
        "409 config_patch_not_atomic",
        lambda f: f.conflict("config_patch_not_atomic"),
        TelemtConflict,
        409,
        "config_patch_not_atomic",
        False,
    ),
    (
        "404 user",
        lambda f: f.http_error(404, "not_found", "User not found"),
        TelemtNotFound,
        404,
        "not_found",
        False,
    ),
]
IDS = [case[0] for case in INJECTIONS]
CASES = [case[1:] for case in INJECTIONS]


@pytest.mark.parametrize(("inject", "cls", "status", "code", "seen"), CASES, ids=IDS)
async def test_every_injected_failure_maps_to_its_error_class(
    fake_node: Factory,
    inject: Callable[[FailurePlan], object],
    cls: type[TelemtError],
    status: int | None,
    code: str | None,
    seen: bool,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    inject(node.failures)
    client = node.client()
    with pytest.raises(TelemtError) as caught:
        await client.health()
    error = caught.value
    assert type(error) is cls
    assert error.status == status
    assert error.code == code
    assert error.endpoint == "GET /v1/health"
    assert error.__context__ is None
    assert error.__cause__ is None
    assert bool(node.requests) is seen
    assert len(node.requests) <= 1  # the client made exactly one attempt


@pytest.mark.parametrize(("inject", "cls", "status", "code", "seen"), CASES, ids=IDS)
async def test_the_same_failures_on_a_mutation(
    fake_node: Factory,
    inject: Callable[[FailurePlan], object],
    cls: type[TelemtError],
    status: int | None,
    code: str | None,
    seen: bool,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    inject(node.failures)
    client = node.client()
    with pytest.raises(TelemtError) as caught:
        await client.patch_user("alice", {"max_tcp_conns": 3})
    assert type(caught.value) is cls
    assert caught.value.endpoint == "PATCH /v1/users/{name}"
    applied = node.state.get_user("alice")["max_tcp_conns"] == 3
    assert applied is seen  # "after" failures were executed by the node, "before" ones were not


@pytest.mark.parametrize(("inject", "cls", "status", "code", "seen"), CASES, ids=IDS)
async def test_the_node_recovers_when_the_failure_is_gone(
    fake_node: Factory,
    inject: Callable[[FailurePlan], object],
    cls: type[TelemtError],
    status: int | None,
    code: str | None,
    seen: bool,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    inject(node.failures)
    client = node.client()
    with pytest.raises(TelemtError):
        await client.health()
    node.failures.clear()
    assert (await client.health()).data.status == "ok"


# ---------------------------------------------------------------------------
# which errors are worth retrying, and when (design 5.4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("inject", "retryable", "delays"),
    [
        (lambda f: f.down(), True, [5.0, 10.0, 20.0, 40.0]),
        (lambda f: f.http_error(503, "maestro_unavailable"), True, [5.0, 10.0, 20.0, 40.0]),
        (lambda f: f.truncated_json(), True, [5.0, 10.0, 20.0, 40.0]),
        (lambda f: f.conflict(), True, [0.0, 0.0, 0.0, 5.0]),
        (lambda f: f.unauthorized(), False, [600.0] * 4),
        (lambda f: f.http_error(400, "bad_request"), False, [600.0] * 4),
        (lambda f: f.http_error(404, "not_found", "User not found"), False, [None] * 4),
    ],
    ids=["transport", "5xx", "bad json", "conflict", "auth", "400", "404"],
)
async def test_retry_advice_for_real_errors(
    fake_node: Factory,
    inject: Callable[[FailurePlan], object],
    retryable: bool,
    delays: list[float | None],
) -> None:
    node = fake_node("node-a")
    inject(node.failures)
    with pytest.raises(TelemtError) as caught:
        await node.client().health()
    error = caught.value
    assert is_retryable(error) is retryable
    assert [retry_delay(error, n, mid) for n in (1, 2, 3, 4)] == delays


async def test_the_constants_the_conflict_advice_relies_on() -> None:
    assert CONFLICT_IMMEDIATE_RETRIES == 3


# ---------------------------------------------------------------------------
# specific failure shapes
# ---------------------------------------------------------------------------


async def test_a_redirect_is_not_followed_and_credentials_do_not_leave(fake_node: Factory) -> None:
    node = fake_node("node-a")
    node.failures.redirect("http://198.51.100.7/v1/health")
    with pytest.raises(TelemtServerError) as caught:
        await node.client().health()
    assert caught.value.status == 302
    assert node.requests == []


async def test_a_node_that_is_not_ready_is_data_not_an_error(fake_node: Factory) -> None:
    node = fake_node("node-a")
    node.state.set_ready(admission_open=False)
    reply = await node.client().ready()
    assert reply.status == 503
    assert reply.data.ready is False


async def test_ready_503_error_envelope_from_a_disabled_api_is_an_error(fake_node: Factory) -> None:
    node = fake_node("node-a")
    node.failures.http_error(503, "api_disabled", endpoint="GET /v1/health/ready")
    with pytest.raises(TelemtServerError) as caught:
        await node.client().ready()
    assert caught.value.code == "api_disabled"


async def test_bad_request_from_the_node_when_the_client_could_not_know(fake_node: Factory) -> None:
    node = fake_node("node-a")
    with pytest.raises(TelemtBadRequest) as caught:
        await node.client().create_user("alice", SECRET_A, limits=UserLimits(rate_limit_down_bps=0))
    assert caught.value.status == 400
    assert caught.value.code == "bad_request"
    assert node.state.usernames == []


async def test_a_body_over_the_nodes_limit_is_a_bad_request(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, body_limit=30)
    with pytest.raises(TelemtBadRequest) as caught:
        await node.client().create_user("bob", SECRET_B)
    assert (caught.value.status, caught.value.code) == (413, "payload_too_large")
    assert node.state.usernames == ["alice"]


async def test_route_not_found_is_not_a_missing_user(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.http_error(404, "not_found", "Route not found", endpoint="GET /v1/users/alice")
    with pytest.raises(TelemtNotFound) as caught:
        await node.client().user("alice")
    assert caught.value.route is True
    assert not caught.value.is_missing_user
    assert node.requests == []


async def test_an_old_telemt_without_the_route_is_not_mistaken_for_an_absent_user(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.http_error(404, "not_found", "Route not found", endpoint="DELETE *")
    with pytest.raises(TelemtNotFound) as caught:
        await node.client().delete_user("alice")
    assert caught.value.route is True
    assert node.state.usernames == ["alice"]


async def test_an_empty_gray_action_200_answer_is_not_mistaken_for_an_empty_user_list(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.raw_response(200, b"", endpoint="GET /v1/users")
    with pytest.raises(TelemtServerError, match="not JSON"):
        await node.client().users()


async def test_a_truncated_listing_never_yields_partial_data(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={f"user-{i:03d}": SECRET_A for i in range(50)})
    client = node.client()
    for keep in (1, 100, 5000, 20000):
        handle = node.failures.truncated_json(keep=keep, endpoint="GET /v1/users")
        with pytest.raises(TelemtServerError):
            await client.users()
        handle.remove()
    assert len((await client.users()).data) == 50


# ---------------------------------------------------------------------------
# one endpoint at a time, and counting calls
# ---------------------------------------------------------------------------


async def test_a_failure_on_one_endpoint_leaves_the_others_alone(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.http_error(500, endpoint="GET /v1/users")
    client = node.client()
    with pytest.raises(TelemtServerError):
        await client.users()
    assert (await client.user("alice")) is not None
    assert (await client.active_ips()).data.by_user() == {}
    assert (await client.health()).status == 200
    assert (await client.system_info()).status == 200
    assert (await client.stats_summary()).status == 200
    assert (await client.config_domains()).status == 200
    assert (await client.security_posture()).status == 200
    assert (await client.ready()).status == 200


async def test_a_transient_failure_clears_by_itself(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.down(times=2)
    client = node.client()
    for _ in range(2):
        with pytest.raises(TelemtTransportError):
            await client.health()
    assert (await client.health()).status == 200


async def test_the_nth_call_fails(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.http_error(500, endpoint="GET /v1/health", skip=2, times=1)
    client = node.client()
    outcomes = []
    for _ in range(5):
        try:
            await client.health()
            outcomes.append("ok")
        except TelemtServerError:
            outcomes.append("500")
    assert outcomes == ["ok", "ok", "500", "ok", "ok"]


async def test_failures_in_a_poll_cycle_are_independent(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.failures.http_error(500, endpoint="GET /v1/system/info", times=1)
    client = node.client()
    results: list[object] = []
    for call in (client.system_info, client.users, client.system_info):
        try:
            results.append((await call()).status)
        except TelemtError as exc:
            results.append(exc.kind)
    assert results == ["server", 200, 200]


# ---------------------------------------------------------------------------
# the answer was lost: idempotency (design 5.3)
# ---------------------------------------------------------------------------


async def test_a_lost_create_answer_is_recovered_through_user_exists_and_a_get(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a")
    client = node.client()
    node.failures.drop(when="after", endpoint="POST /v1/users", times=1)
    with pytest.raises(TelemtTransportError):
        await client.create_user("alice", SECRET_A, expiration=1792270740)
    assert node.state.usernames == ["alice"]  # the node did create the user
    with pytest.raises(TelemtConflict) as caught:
        await client.create_user("alice", SECRET_A, expiration=1792270740)
    assert caught.value.user_exists
    observed = await client.user("alice")
    assert observed is not None
    assert observed.data.expires_at == 1792270740
    assert observed.data.observed_secret_fp() is not None


@pytest.mark.parametrize("lost", ["drop", "hang"])
async def test_a_lost_patch_answer_is_harmless_to_repeat(fake_node: Factory, lost: str) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client(timeouts=ClientTimeouts(total=0.1))
    getattr(node.failures, lost)(when="after", endpoint="PATCH *", times=1)
    with pytest.raises(TelemtTransportError):
        await client.patch_user("alice", {"max_tcp_conns": 7})
    revision_after_first = node.state.revision
    reply = await client.patch_user("alice", {"max_tcp_conns": 7})
    assert reply.data.max_tcp_conns == 7
    assert reply.revision == revision_after_first  # the second PATCH changed nothing
    assert node.state.config_reload_count == 1


async def test_a_lost_delete_answer_leaves_a_delete_that_reports_absence(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    client = node.client()
    node.failures.reset_mid_body(endpoint="DELETE *", times=1)
    with pytest.raises(TelemtTransportError):
        await client.delete_user("bob")
    assert node.state.usernames == ["alice"]
    assert await client.delete_user("bob") is None


async def test_a_lost_disable_answer_is_safe_to_repeat(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    node.state.set_active_ips("alice", ["203.0.113.5"])
    node.failures.drop(when="after", times=1)
    with pytest.raises(TelemtTransportError):
        await client.disable_user("alice")
    revision = node.state.revision
    reply = await client.disable_user("alice")
    assert reply.data.enabled is False
    assert reply.revision == revision


async def test_a_failed_mutation_before_the_node_leaves_nothing_behind(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    revision = node.state.revision
    node.failures.down(times=1)
    with pytest.raises(TelemtTransportError):
        await client.create_user("bob", SECRET_B)
    assert node.state.usernames == ["alice"]
    assert node.state.revision == revision
    assert (await client.create_user("bob", SECRET_B)).status == 202
