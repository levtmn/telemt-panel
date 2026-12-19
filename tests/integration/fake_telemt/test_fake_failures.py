"""Failure injection of the fake telemt: plan semantics and what each rule looks like on the wire.

Raw ``httpx`` is used so that these tests pin the fake itself; how the client reacts is tested in
``tests/integration/test_telemt_client_*.py``.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest
import pytest_asyncio

from tests.integration.fake_telemt import SECRET_A, SECRET_B
from tests.integration.fake_telemt.failures import (
    ConnectionAborted,
    Down,
    ErrorEnvelope,
    FailureInjector,
    FailurePlan,
    Hang,
)
from tests.integration.fake_telemt.node import FakeNode

Factory = Callable[..., FakeNode]
Env = tuple[FakeNode, httpx.AsyncClient]


@pytest_asyncio.fixture
async def env(fake_node: Factory) -> AsyncIterator[Env]:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        yield node, http


async def statuses(http: httpx.AsyncClient, path: str, n: int) -> list[int]:
    return [(await http.get(path)).status_code for _ in range(n)]


# ---------------------------------------------------------------------------
# the plan
# ---------------------------------------------------------------------------


def test_add_validates_times_and_skip() -> None:
    plan = FailurePlan()
    for times in (0, -1):
        with pytest.raises(ValueError, match="times"):
            plan.add(Down(), times=times)
    with pytest.raises(ValueError, match="skip"):
        plan.add(Down(), skip=-1)
    assert not plan.armed


@pytest.mark.parametrize(
    ("pattern", "method", "path", "matches"),
    [
        ("*", "GET", "/v1/users", True),
        ("*", "POST", "/anything", True),
        ("GET /v1/users", "GET", "/v1/users", True),
        ("GET /v1/users", "POST", "/v1/users", False),
        ("GET /v1/users", "GET", "/v1/users/alice", False),
        ("GET /v1/users*", "GET", "/v1/users/alice", True),
        ("* /v1/users/*", "DELETE", "/v1/users/alice", True),
        ("* /v1/users/*", "GET", "/v1/users", False),
        ("POST /v1/users/*/disable", "POST", "/v1/users/alice/disable", True),
        ("POST /v1/users/*/disable", "POST", "/v1/users/alice/enable", False),
        ("get /v1/users", "GET", "/v1/users", False),  # patterns are case-sensitive
        ("GET /v1/health", "get", "/v1/health", True),  # the method is upper-cased
        ("GET /v1/health?", "GET", "/v1/health", False),
    ],
)
def test_endpoint_patterns(pattern: str, method: str, path: str, matches: bool) -> None:
    plan = FailurePlan()
    plan.down(endpoint=pattern)
    assert (plan.take(method, path) is not None) is matches


def test_skip_and_times_count_only_matching_calls() -> None:
    plan = FailurePlan()
    handle = plan.down(endpoint="GET /v1/users", skip=2, times=2)
    fired = []
    for _ in range(7):
        plan.take("GET", "/v1/health")  # never matches, never counts
        fired.append(plan.take("GET", "/v1/users") is not None)
        assert handle.hits == sum(fired)
    assert fired == [False, False, True, True, False, False, False]
    assert handle.hits == 2
    assert handle.active is False
    assert not plan.armed


def test_without_times_a_rule_fires_forever() -> None:
    plan = FailurePlan()
    handle = plan.down()
    assert all(plan.take("GET", "/x") is not None for _ in range(50))
    assert handle.hits == 50
    assert handle.active


def test_the_first_matching_rule_wins_and_exhausted_rules_fall_through() -> None:
    plan = FailurePlan()
    plan.add(Hang(), times=1)
    plan.add(ErrorEnvelope(500, "boom"), times=1)
    plan.down()
    kinds = [type(plan.take("GET", "/x")).__name__ for _ in range(4)]
    assert kinds == ["Hang", "ErrorEnvelope", "Down", "Down"]


def test_a_rule_that_is_skipping_lets_later_rules_fire() -> None:
    plan = FailurePlan()
    plan.add(Hang(), skip=1)
    plan.add(ErrorEnvelope(500, "boom"))
    assert type(plan.take("GET", "/x")).__name__ == "ErrorEnvelope"  # the hang rule skips this one
    assert type(plan.take("GET", "/x")).__name__ == "Hang"


def test_remove_and_clear() -> None:
    plan = FailurePlan()
    first = plan.down(endpoint="GET /a")
    plan.down(endpoint="GET /b")
    first.remove()
    assert first.active is False
    assert plan.take("GET", "/a") is None
    assert plan.take("GET", "/b") is not None
    plan.clear()
    assert not plan.armed
    assert plan.take("GET", "/b") is None
    assert plan.log == [("GET", "/b", "Down")]  # the log survives clear()


def test_the_log_records_each_fired_rule() -> None:
    plan = FailurePlan()
    plan.http_error(503, endpoint="GET /v1/health", times=1)
    plan.down(endpoint="POST *", times=1)
    plan.take("GET", "/v1/users")
    plan.take("POST", "/v1/users")
    plan.take("GET", "/v1/health")
    assert plan.log == [("POST", "/v1/users", "Down"), ("GET", "/v1/health", "ErrorEnvelope")]


def test_connection_aborted_defaults() -> None:
    aborted = ConnectionAborted("closed")
    assert aborted.mode == "closed"
    assert (aborted.status, aborted.headers, aborted.partial) == (0, [], b"")


# ---------------------------------------------------------------------------
# connection-level rules
# ---------------------------------------------------------------------------


async def test_down_is_connection_refused_and_the_app_never_sees_the_request(env: Env) -> None:
    node, http = env
    node.failures.down()
    with pytest.raises(httpx.ConnectError, match="refused"):
        await http.get("/v1/health")
    assert node.requests == []
    node.failures.clear()
    assert (await http.get("/v1/health")).status_code == 200


async def test_down_applies_to_mutations_too_without_executing_them(env: Env) -> None:
    node, http = env
    node.failures.down()
    with pytest.raises(httpx.ConnectError):
        await http.post("/v1/users", json={"username": "carol"})
    assert node.state.usernames == ["alice", "bob"]


async def test_connect_timeout(env: Env) -> None:
    node, http = env
    node.failures.connect_timeout(times=1)
    with pytest.raises(httpx.ConnectTimeout):
        await http.get("/v1/health")
    assert (await http.get("/v1/health")).status_code == 200


async def test_drop_before_closes_without_a_response_and_without_effect(env: Env) -> None:
    node, http = env
    node.failures.drop()
    with pytest.raises(httpx.RemoteProtocolError, match="Server disconnected"):
        await http.post("/v1/users", json={"username": "carol"})
    assert node.state.usernames == ["alice", "bob"]
    assert node.requests == []


async def test_drop_after_applies_the_request_and_then_loses_the_answer(env: Env) -> None:
    node, http = env
    node.failures.drop(when="after", times=1)
    with pytest.raises(httpx.RemoteProtocolError):
        await http.post("/v1/users", json={"username": "carol", "secret": SECRET_A})
    assert node.state.usernames == ["alice", "bob", "carol"]  # it was executed
    assert [(r.method, r.status) for r in node.requests] == [("POST", 202)]
    again = await http.post("/v1/users", json={"username": "carol", "secret": SECRET_A})
    assert again.status_code == 409  # the retry meets the user it created


async def test_hang_never_answers(env: Env) -> None:
    node, http = env
    node.failures.hang(times=1)
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.05):
            await http.get("/v1/health")
    assert node.requests == []
    assert (await http.get("/v1/health")).status_code == 200


async def test_hang_after_has_applied_the_request(env: Env) -> None:
    node, http = env
    node.failures.hang(when="after", endpoint="POST /v1/users", times=1)
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.05):
            await http.post("/v1/users", json={"username": "carol"})
    assert "carol" in node.state.usernames


async def test_a_hanging_call_does_not_block_a_concurrent_one(env: Env) -> None:
    node, http = env
    node.failures.hang(endpoint="GET /v1/users", times=1)

    async def slow_one() -> None:
        async with asyncio.timeout(0.2):
            await http.get("/v1/users")

    task = asyncio.create_task(slow_one())
    await asyncio.sleep(0)
    assert (await http.get("/v1/health")).status_code == 200
    with pytest.raises(TimeoutError):
        await task


async def test_slow_delays_the_normal_answer(env: Env) -> None:
    node, http = env
    node.failures.slow(0.06, times=1)
    started = time.monotonic()
    response = await http.get("/v1/health")
    assert time.monotonic() - started >= 0.05
    assert response.status_code == 200
    assert response.json()["data"] == {"status": "ok", "read_only": False}


async def test_slow_past_the_callers_deadline_times_out(env: Env) -> None:
    node, http = env
    node.failures.slow(1.0, times=1)
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.05):
            await http.get("/v1/health")


async def test_slow_after_applies_first_and_answers_late(env: Env) -> None:
    node, http = env
    node.failures.slow(0.03, when="after", times=1)
    response = await http.post("/v1/users", json={"username": "carol"})
    assert response.status_code == 202
    assert "carol" in node.state.usernames


# ---------------------------------------------------------------------------
# HTTP-level rules
# ---------------------------------------------------------------------------


async def test_http_error_is_an_exact_error_envelope(env: Env) -> None:
    node, http = env
    node.failures.http_error(503, "maestro_unavailable", "Maestro is away", times=1)
    response = await http.get("/v1/users")
    assert response.status_code == 503
    assert response.headers["content-type"] == "application/json; charset=utf-8"
    assert response.text == (
        '{"ok":false,"error":{"code":"maestro_unavailable","message":"Maestro is away"},'
        '"request_id":0}'
    )
    assert node.requests == []  # before: the app never ran


async def test_http_error_defaults_to_a_500_internal_error(env: Env) -> None:
    node, http = env
    node.failures.http_error(500)
    body = (await http.get("/v1/health")).json()
    assert body["error"]["code"] == "internal_error"
    assert body["error"]["message"] == "injected failure"


async def test_http_error_after_applies_the_mutation(env: Env) -> None:
    node, http = env
    node.failures.http_error(500, when="after", times=1)
    response = await http.post("/v1/users", json={"username": "carol"})
    assert response.status_code == 500
    assert "carol" in node.state.usernames
    assert [r.status for r in node.requests] == [202]


async def test_raw_response_is_not_telemts_envelope(env: Env) -> None:
    node, http = env
    node.failures.raw_response(502, b"<html>Bad Gateway</html>", times=1)
    node.failures.raw_response()  # then the gray_action=200 answer: empty text/html
    bad = await http.get("/v1/health")
    assert (bad.status_code, bad.text) == (502, "<html>Bad Gateway</html>")
    assert bad.headers["content-type"].startswith("text/html")
    gray = await http.get("/v1/health")
    assert (gray.status_code, gray.content) == (200, b"")


async def test_unauthorized_ignores_the_header(env: Env) -> None:
    node, http = env
    node.failures.unauthorized(times=1)
    response = await http.get("/v1/health")
    assert response.status_code == 401
    assert response.json()["error"] == {
        "code": "unauthorized",
        "message": "Missing or invalid Authorization header",
    }
    assert (await http.get("/v1/health")).status_code == 200


async def test_unauthorized_can_start_after_some_good_calls(env: Env) -> None:
    node, http = env
    node.failures.unauthorized(skip=2)
    assert await statuses(http, "/v1/health", 4) == [200, 200, 401, 401]


async def test_forbidden_and_conflict_shortcuts(env: Env) -> None:
    node, http = env
    node.failures.forbidden(endpoint="GET /v1/health", times=1)
    node.failures.forbidden("read_only", endpoint="GET /v1/users", times=1)
    node.failures.conflict(endpoint="POST /v1/users", times=1)
    node.failures.conflict("config_patch_not_atomic", endpoint="PATCH *", times=1)
    forbidden = (await http.get("/v1/health")).json()["error"]["code"]
    read_only = (await http.get("/v1/users")).json()["error"]["code"]
    created = await http.post("/v1/users", json={"username": "carol"})
    patched = await http.patch("/v1/users/alice", json={})
    assert (forbidden, read_only) == ("forbidden", "read_only")
    assert created.status_code == 409
    assert created.json()["error"]["code"] == "revision_conflict"
    assert patched.json()["error"]["code"] == "config_patch_not_atomic"


async def test_truncated_json_keeps_valid_framing_but_cuts_the_body(env: Env) -> None:
    node, http = env
    full = (await http.get("/v1/users")).content
    node.failures.truncated_json(times=1)
    cut = await http.get("/v1/users")
    assert cut.status_code == 200
    assert cut.headers["content-type"] == "application/json; charset=utf-8"
    assert int(cut.headers["content-length"]) == len(cut.content)
    assert len(cut.content) == len(full) // 2
    assert cut.content == full[: len(full) // 2]
    with pytest.raises(json.JSONDecodeError):
        cut.json()


async def test_truncated_json_at_a_given_length(env: Env) -> None:
    node, http = env
    node.failures.truncated_json(keep=10, times=1)
    cut = await http.get("/v1/health")
    assert cut.content == b'{"ok":true'
    assert cut.headers["content-length"] == "10"


async def test_truncated_json_applies_mutations(env: Env) -> None:
    node, http = env
    node.failures.truncated_json(endpoint="POST /v1/users", times=1)
    response = await http.post("/v1/users", json={"username": "carol"})
    assert response.status_code == 202
    with pytest.raises(json.JSONDecodeError):
        response.json()
    assert "carol" in node.state.usernames


async def test_reset_mid_body_fails_while_the_body_is_read(env: Env) -> None:
    node, http = env
    node.failures.reset_mid_body(times=1)
    async with http.stream("GET", "/v1/users") as response:
        assert response.status_code == 200
        assert int(response.headers["content-length"]) > 0
        received: list[bytes] = []

        async def read_all() -> None:
            async for chunk in response.aiter_bytes():
                received.append(chunk)

        with pytest.raises(httpx.RemoteProtocolError, match=r"incomplete|complete"):
            await read_all()
    assert 0 < len(b"".join(received)) < int(response.headers["content-length"])
    assert (await http.get("/v1/users")).status_code == 200


async def test_reset_mid_body_has_applied_the_request(env: Env) -> None:
    node, http = env
    node.failures.reset_mid_body(endpoint="POST /v1/users", times=1)
    with pytest.raises(httpx.RemoteProtocolError):
        await http.post("/v1/users", json={"username": "carol"})
    assert "carol" in node.state.usernames


@pytest.mark.parametrize(
    ("remove", "missing"),
    [("data", "data"), ("revision", "revision")],
)
async def test_wrong_shape_removes_an_envelope_key(env: Env, remove: str, missing: str) -> None:
    node, http = env
    node.failures.wrong_shape(remove)  # type: ignore[arg-type]
    body = (await http.get("/v1/health")).json()
    assert missing not in body
    assert body["ok"] is True
    assert set(body) == {"ok", "data", "revision"} - {missing}


async def test_wrong_shape_ok_false_keeps_http_200(env: Env) -> None:
    node, http = env
    node.failures.wrong_shape("ok")
    response = await http.get("/v1/health")
    assert response.status_code == 200
    assert response.json()["ok"] is False
    assert "data" in response.json()


async def test_redirect_points_elsewhere_and_is_not_followed(env: Env) -> None:
    node, http = env
    node.failures.redirect(times=1)
    response = await http.get("/v1/health")
    assert response.status_code == 302
    assert response.headers["location"] == "http://198.51.100.7/v1/users"
    node.failures.redirect("http://example.net/x", times=1)
    other = await http.get("/v1/health")
    assert other.headers["location"] == "http://example.net/x"


# ---------------------------------------------------------------------------
# per endpoint, per node, bookkeeping
# ---------------------------------------------------------------------------


async def test_a_rule_hits_only_its_endpoint(env: Env) -> None:
    node, http = env
    node.failures.http_error(500, endpoint="GET /v1/users")
    assert (await http.get("/v1/users")).status_code == 500
    assert (await http.get("/v1/users/alice")).status_code == 200
    assert (await http.get("/v1/health")).status_code == 200
    assert (await http.post("/v1/users", json={"username": "carol"})).status_code == 202


async def test_the_path_is_matched_without_the_trailing_slash(env: Env) -> None:
    node, http = env
    node.failures.http_error(500, endpoint="GET /v1/users")
    assert (await http.get("/v1/users/")).status_code == 500


async def test_failure_plans_are_per_node(fake_node: Factory) -> None:
    first = fake_node("node-a")
    second = fake_node("node-b")
    first.failures.down()
    async with first.http() as one, second.http() as two:
        with pytest.raises(httpx.ConnectError):
            await one.get("/v1/health", headers={"Authorization": first.auth_header or ""})
        ok = await two.get("/v1/health", headers={"Authorization": second.auth_header or ""})
        assert ok.status_code == 200


async def test_handles_count_hits_per_rule(env: Env) -> None:
    node, http = env
    health = node.failures.http_error(500, endpoint="GET /v1/health")
    users = node.failures.http_error(500, endpoint="GET /v1/users", times=1)
    await statuses(http, "/v1/health", 3)
    await statuses(http, "/v1/users", 3)
    assert (health.hits, users.hits) == (3, 1)


async def test_the_app_alone_has_no_rules_and_adds_no_overhead_path(env: Env) -> None:
    node, http = env
    assert not node.failures.armed
    assert (await http.get("/v1/health")).status_code == 200
    assert node.failures.log == []


async def test_non_http_scopes_pass_through_the_injector() -> None:
    seen: list[str] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope["type"])

    plan = FailurePlan()
    plan.down()
    injector = FailureInjector(inner, plan)
    await injector({"type": "websocket"}, None, None)  # type: ignore[arg-type]
    assert seen == ["websocket"]
    assert plan.log == []
