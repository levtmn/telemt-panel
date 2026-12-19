"""Edges of the fake's failure injection and request handling that a mutation check found unpinned.

The fake is the oracle of every client test, so its boundaries are pinned like production code:
what ``clear()`` does to handles, how much of a body a reset connection delivers, how paths are
normalised for rules and the request log, and the exact body-size limit.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable

import httpx
import pytest
import pytest_asyncio

from tests.integration.fake_telemt import SECRET_A, SECRET_B
from tests.integration.fake_telemt.failures import FailurePlan
from tests.integration.fake_telemt.node import FakeNode

Factory = Callable[..., FakeNode]
Env = tuple[FakeNode, httpx.AsyncClient]


@pytest_asyncio.fixture
async def env(fake_node: Factory) -> AsyncIterator[Env]:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        yield node, http


# ---------------------------------------------------------------------------
# handles
# ---------------------------------------------------------------------------


def test_clear_deactivates_every_handle() -> None:
    plan = FailurePlan()
    handles = [plan.down(), plan.hang(endpoint="GET /a"), plan.http_error(500, times=2)]
    assert [h.active for h in handles] == [True, True, True]
    plan.clear()
    assert [h.active for h in handles] == [False, False, False]
    assert plan.take("GET", "/a") is None


def test_a_rule_that_used_up_its_times_is_inactive() -> None:
    plan = FailurePlan()
    handle = plan.down(times=2)
    plan.take("GET", "/a")
    assert handle.active is True
    plan.take("GET", "/a")
    assert (handle.active, handle.hits) == (False, 2)
    assert not plan.armed


# ---------------------------------------------------------------------------
# a reset connection delivers half of the body
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/v1/health", "/v1/users", "/v1/system/info"])
async def test_reset_mid_body_delivers_exactly_half_of_the_body(env: Env, path: str) -> None:
    node, http = env
    full = (await http.get(path)).content
    node.failures.reset_mid_body(times=1)
    chunks: list[bytes] = []

    async def read_until_reset(response: httpx.Response) -> None:
        async for chunk in response.aiter_raw():
            chunks.append(chunk)

    async with http.stream("GET", path) as response:
        with pytest.raises(httpx.RemoteProtocolError):
            await read_until_reset(response)
    assert b"".join(chunks) == full[: len(full) // 2]


async def test_truncated_json_default_keeps_half_and_an_exact_length_keeps_that_many(
    env: Env,
) -> None:
    node, http = env
    full = (await http.get("/v1/users")).content
    node.failures.truncated_json(times=1)
    half = await http.get("/v1/users")
    node.failures.truncated_json(keep=7, times=1)
    seven = await http.get("/v1/users")
    assert half.content == full[: len(full) // 2]
    assert int(half.headers["content-length"]) == len(full) // 2
    assert seven.content == full[:7]


# ---------------------------------------------------------------------------
# paths
# ---------------------------------------------------------------------------


async def test_the_root_path_keeps_its_slash_for_rules_and_the_request_log(env: Env) -> None:
    node, http = env
    handle = node.failures.http_error(500, endpoint="GET /", times=1)
    assert (await http.get("/")).status_code == 500
    assert handle.hits == 1
    assert node.requests == []  # the injected answer is in front of the application
    assert (await http.get("/")).status_code == 404
    assert node.requests[-1].path == "/"  # not "" (a slash is only trimmed from longer paths)


async def test_every_trailing_slash_is_trimmed_as_the_real_server_does(env: Env) -> None:
    node, http = env
    await http.get("/v1/health/")
    await http.get("/v1/health//")
    await http.get(f"{node.base_url}//")  # absolute: a relative "//" would be a network path
    assert [r.path for r in node.requests] == ["/v1/health", "/v1/health", ""]
    handle = node.failures.http_error(500, endpoint="GET ", times=1)
    assert (await http.get(f"{node.base_url}//")).status_code == 500  # rules see it trimmed too
    assert handle.hits == 1


async def test_a_query_string_is_not_part_of_the_path(env: Env) -> None:
    node, http = env
    node.failures.http_error(503, endpoint="GET /v1/health", times=1)
    assert (await http.get("/v1/health?x=1")).status_code == 503
    await http.get("/v1/users?limit=1")
    assert node.requests[-1].path == "/v1/users"


# ---------------------------------------------------------------------------
# the request body limit is inclusive
# ---------------------------------------------------------------------------


CREATE = json.dumps({"username": "bob", "secret": SECRET_B}, separators=(",", ":")).encode()


def padded_create(total: int) -> bytes:
    """A valid create request of exactly ``total`` bytes (trailing JSON whitespace)."""
    assert len(CREATE) <= total
    return CREATE + b" " * (total - len(CREATE))


@pytest.mark.parametrize(("extra", "accepted"), [(-1, True), (0, True), (1, False)])
async def test_a_body_of_exactly_the_limit_is_accepted_one_more_byte_is_not(
    fake_node: Factory, extra: int, accepted: bool
) -> None:
    limit = len(CREATE) + 5
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, body_limit=limit)
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        response = await http.post("/v1/users", content=padded_create(limit + extra))
    assert (response.status_code in (201, 202)) is accepted
    if not accepted:
        assert (response.status_code, response.json()["error"]["code"]) == (
            413,
            "payload_too_large",
        )
    assert ("bob" in node.state.usernames) is accepted


# ---------------------------------------------------------------------------
# the request log and the one unused mutation endpoint the fake still answers
# ---------------------------------------------------------------------------


async def test_the_request_log_keeps_the_json_of_every_body_request(env: Env) -> None:
    node, http = env
    await http.post("/v1/users", json={"username": "bob", "secret": SECRET_B})
    await http.patch("/v1/users/bob", json={"max_tcp_conns": 3, "user_ad_tag": None})
    await http.patch("/v1/config", json={"general": {"log_level": "debug"}})
    await http.post("/v1/users/bob/disable")
    await http.get("/v1/users")
    assert [(r.method, r.path, r.json) for r in node.requests] == [
        ("POST", "/v1/users", {"username": "bob", "secret": SECRET_B}),
        ("PATCH", "/v1/users/bob", {"max_tcp_conns": 3, "user_ad_tag": None}),
        ("PATCH", "/v1/config", {"general": {"log_level": "debug"}}),
        ("POST", "/v1/users/bob/disable", None),
        ("GET", "/v1/users", None),
    ]


async def test_the_reload_endpoint_answers_with_the_accepted_document(env: Env) -> None:
    _, http = env
    response = await http.post("/v1/system/reload")
    assert response.status_code == 202
    assert response.json()["data"] == {
        "reload_id": 1,
        "target_generation": 2,
        "state": "accepted",
        "mode": "instant",
    }
