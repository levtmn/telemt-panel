"""Behaviour of the fake that was corrected after a differential run against a REAL telemt 3.5.11.

The tag was built (debug profile) and the same raw HTTP requests were sent to it and to the fake;
every case below is a place where they differed. The expected values are what the real server
answered, so a regression of the fake shows up here, not in a production incident.

Not reproduced (the real server accepts them, the fake answers 400): a leap second
(``2026-12-31T20:59:60Z``, printed back as ``...:60+00:00``) and year ``0000`` in
``expiration_rfc3339``; Python's ``datetime`` cannot represent them. The panel never sends such
values; ``tests/unit/test_telemt_models.py`` pins what the client does when a node reports one.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest
import pytest_asyncio

from mtpanel.telemt import TelemtConflict, TelemtServerError, UserLimits, is_retryable, retry_delay
from tests.integration.fake_telemt import SECRET_A, SECRET_B, SECRET_C
from tests.integration.fake_telemt.node import FakeNode
from tests.integration.fake_telemt.state import ACCESS_TABLES
from tests.integration.fake_telemt.test_fake_api import data_of, error_of

Env = tuple[FakeNode, httpx.AsyncClient]
Factory = Callable[..., FakeNode]


@pytest_asyncio.fixture
async def env(fake_node: Factory) -> AsyncIterator[Env]:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    assert node.auth_header is not None
    async with node.http(headers={"Authorization": node.auth_header}) as http:
        yield node, http


# ---------------------------------------------------------------------------
# the answer is built before the file watcher applies the change
# ---------------------------------------------------------------------------


async def test_a_mutation_of_a_user_in_the_runtime_is_200(env: Env) -> None:
    """Only create and delete are late: patch / enable / disable look at a user the runtime has."""
    _node, http = env
    assert (await http.patch("/v1/users/alice", json={"max_tcp_conns": 3})).status_code == 200
    assert (await http.post("/v1/users/alice/disable")).status_code == 200
    assert (await http.post("/v1/users/alice/enable")).status_code == 200


async def test_deleting_a_user_the_runtime_never_had_is_200_without_a_lingering_copy(
    fake_node: Factory,
) -> None:
    node = fake_node(
        "node-a", initial_users={"alice": SECRET_A}, runtime_lag_seconds=60, late_watcher=True
    )
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        await http.post("/v1/users", json={"username": "carol", "secret": SECRET_C})
        response = await http.delete("/v1/users/carol")  # carol is not in the runtime yet
        assert response.status_code == 200
        assert response.json()["data"] == {"username": "carol", "in_runtime": False}
        assert node.state.runtime_usernames() == ["alice"]


async def test_recreating_a_name_the_runtime_still_holds_answers_in_runtime(
    fake_node: Factory,
) -> None:
    node = fake_node(
        "node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B}, runtime_lag_seconds=5
    )
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        await http.delete("/v1/users/bob")
        again = await http.post("/v1/users", json={"username": "bob", "secret": SECRET_C})
        assert again.status_code == 201  # the old incarnation is still in the runtime
        assert data_of(again)["user"]["in_runtime"] is True


async def test_out_of_band_removal_of_a_user_not_yet_in_the_runtime_leaves_no_trace(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, runtime_lag_seconds=30)
    node.state.add_user("carol", SECRET_B)
    node.state.remove_user("carol")
    assert node.state.runtime_usernames() == ["alice"]


# ---------------------------------------------------------------------------
# rate limits: validate_runtime.rs on the candidate config
# ---------------------------------------------------------------------------

PREFIX = "invalid patched config: Config error: access.user_rate_limits"


async def test_create_with_a_zero_rate_limit_entry_is_rejected_with_the_real_message(
    env: Env,
) -> None:
    node, http = env
    before = node.state.revision
    for name, body in (
        ("r00", {"rate_limit_up_bps": 0, "rate_limit_down_bps": 0}),
        ("r0", {"rate_limit_up_bps": 0}),
        ("rd0", {"rate_limit_down_bps": 0}),
    ):
        response = await http.post("/v1/users", json={"username": name, **body})
        assert response.status_code == 400
        assert error_of(response) == (
            "bad_request",
            f"{PREFIX}.{name} must set at least one non-zero direction",
        )
    assert node.state.revision == before


@pytest.mark.parametrize(
    ("body", "direction"),
    [
        ({"rate_limit_up_bps": 100_000_000_001}, "up_bps"),
        ({"rate_limit_down_bps": 100_000_000_001}, "down_bps"),
        ({"rate_limit_up_bps": 5, "rate_limit_down_bps": 2**40}, "down_bps"),
        ({"rate_limit_up_bps": 2**63, "rate_limit_down_bps": 2**63}, "up_bps"),
    ],
)
async def test_a_rate_limit_above_the_cap_is_a_400_and_changes_nothing(
    env: Env, body: dict[str, int], direction: str
) -> None:
    node, http = env
    before = node.state.revision
    created = await http.post("/v1/users", json={"username": "big", **body})
    assert created.status_code == 400
    assert error_of(created) == (
        "bad_request",
        f"{PREFIX}.big.{direction} must be within [0, 100000000000]",
    )
    patched = await http.patch("/v1/users/alice", json=body)
    assert patched.status_code == 400
    assert error_of(patched)[1] == f"{PREFIX}.alice.{direction} must be within [0, 100000000000]"
    assert node.state.revision == before
    assert node.state.usernames == ["alice", "bob"]
    assert data_of(await http.get("/v1/users/alice"))["rate_limit_up_bps"] is None


async def test_the_cap_itself_is_allowed(env: Env) -> None:
    _node, http = env
    created = await http.post(
        "/v1/users",
        json={"username": "edge", "rate_limit_up_bps": 100_000_000_000, "rate_limit_down_bps": 1},
    )
    assert created.status_code == 202
    assert data_of(created)["user"]["rate_limit_up_bps"] == 100_000_000_000


async def test_a_failed_patch_applies_none_of_its_other_fields(env: Env) -> None:
    node, http = env
    before = node.state.revision
    response = await http.patch(
        "/v1/users/alice", json={"max_tcp_conns": 9, "rate_limit_up_bps": 10**12}
    )
    assert response.status_code == 400
    assert node.state.revision == before
    assert data_of(await http.get("/v1/users/alice"))["max_tcp_conns"] is None


# ---------------------------------------------------------------------------
# JSON bodies as serde_json reads them
# ---------------------------------------------------------------------------

SECRET_JSON = f'"secret":"{SECRET_B}"'


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(b'{"username":"dk","username":"dk2"}', id="duplicate known field"),
        pytest.param(b'{"username":"dk","secret":null,"secret":null}', id="duplicate null field"),
        pytest.param(b'\xef\xbb\xbf{"username":"bom"}', id="utf-8 BOM"),
        pytest.param('{"username":"u16"}'.encode("utf-16"), id="utf-16"),
        pytest.param(b'{"username":"\xff"}', id="invalid utf-8"),
        pytest.param(b'{"username":"nan","max_tcp_conns":NaN}', id="NaN literal"),
        pytest.param(b'{"username":"inf","max_tcp_conns":Infinity}', id="Infinity literal"),
        pytest.param(b'{"username":"inf","max_tcp_conns":-Infinity}', id="-Infinity literal"),
        pytest.param(b'{"username":"x"} trailing', id="trailing garbage"),
        pytest.param(b"", id="empty body"),
    ],
)
async def test_create_rejects_bodies_serde_rejects(env: Env, raw: bytes) -> None:
    node, http = env
    response = await http.post("/v1/users", content=raw)
    assert response.status_code == 400
    assert error_of(response) == ("bad_request", "Invalid JSON body")
    assert node.state.usernames == ["alice", "bob"]


async def test_patch_rejects_a_repeated_field_but_not_a_repeated_unknown_key(env: Env) -> None:
    node, http = env
    before = node.state.revision
    twice = await http.patch("/v1/users/alice", content=b'{"max_tcp_conns":1,"max_tcp_conns":2}')
    assert twice.status_code == 400
    assert error_of(twice) == ("bad_request", "Invalid JSON body")
    assert node.state.revision == before
    # ``username`` is not a field of the patch request: serde ignores it, repeated or not
    unknown = await http.patch("/v1/users/alice", content=b'{"username":"a","username":"b"}')
    assert unknown.status_code == 200


async def test_the_same_field_repeated_in_a_nested_value_is_not_the_requests_business(
    env: Env,
) -> None:
    _node, http = env
    body = b'{"username":"nest","extra":{"k":1,"k":2}}'
    assert (await http.post("/v1/users", content=body)).status_code == 202


# ---------------------------------------------------------------------------
# expiration_rfc3339 as chrono parses and prints it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sent",
    [
        " 2026-12-31T20:59:00Z",
        "2026-12-31T20:59:00Z ",
        "2026-12-31T20:59:00Z\n",
        "\t2026-12-31T20:59:00Z",
    ],
)
async def test_whitespace_around_an_expiry_is_invalid(env: Env, sent: str) -> None:
    node, http = env
    response = await http.post("/v1/users", json={"username": "ws", "expiration_rfc3339": sent})
    assert response.status_code == 400
    assert error_of(response) == ("bad_request", "expiration_rfc3339 must be valid RFC3339")
    patched = await http.patch("/v1/users/alice", json={"expiration_rfc3339": sent})
    assert patched.status_code == 400
    assert node.state.usernames == ["alice", "bob"]


async def test_the_fraction_of_a_patched_expiry_follows_the_value_and_null_clears_it(
    env: Env,
) -> None:
    node, http = env
    shown = data_of(
        await http.patch("/v1/users/alice", json={"expiration_rfc3339": "2027-01-01T20:59:00.5Z"})
    )
    assert shown["expiration_rfc3339"] == "2027-01-01T20:59:00.500+00:00"
    assert node.state.persisted_snapshot()["access"]["user_expirations"] == {
        "alice": "2027-01-01T20:59:00.500Z"
    }
    revision = node.state.revision
    # the same second without the fraction is a different file content: another revision
    plain = data_of(
        await http.patch("/v1/users/alice", json={"expiration_rfc3339": "2027-01-01T20:59:00Z"})
    )
    assert plain["expiration_rfc3339"] == "2027-01-01T20:59:00+00:00"
    assert node.state.revision != revision
    cleared = data_of(await http.patch("/v1/users/alice", json={"expiration_rfc3339": None}))
    assert cleared["expiration_rfc3339"] is None
    again = data_of(
        await http.patch("/v1/users/alice", json={"expiration_rfc3339": "2027-01-01T20:59:00Z"})
    )
    assert again["expiration_rfc3339"] == "2027-01-01T20:59:00+00:00"  # no stale fraction


# ---------------------------------------------------------------------------
# PATCH /v1/config: the 400s before the write that fails on a root-owned file
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "code", "message"),
    [
        (
            {"access": {}},
            "access_not_editable",
            "access.* is managed via the users API, not editable here",
        ),
        ({"access": {"users": {"x": SECRET_A}}, "general": {}}, "access_not_editable", None),
        ({"network": {}}, "section_not_editable", "section not editable: network"),
        (
            {"general": {}, "show_link": []},
            "section_not_editable",
            "section not editable: show_link",
        ),
        ({}, "bad_request", "empty patch: no editable sections"),
        ([], "bad_request", "patch must be a JSON object"),
        (None, "bad_request", "invalid patch: null is not representable in TOML"),
    ],
)
async def test_patch_config_is_refused_before_it_tries_to_write(
    env: Env, body: Any, code: str, message: str | None
) -> None:
    node, http = env
    before = node.state.revision
    response = await http.patch("/v1/config", content=json.dumps(body).encode())
    assert response.status_code == 400
    got_code, got_message = error_of(response)
    assert got_code == code
    if message is not None:
        assert got_message == message
    assert node.state.revision == before


async def test_patch_config_of_an_editable_section_fails_like_a_root_owned_file(env: Env) -> None:
    node, http = env
    before = node.state.revision
    response = await http.patch("/v1/config", json={"general": {"log_level": "verbose"}})
    assert response.status_code == 500
    assert error_of(response) == ("internal_error", DENIED)
    stale = await http.patch("/v1/config", json={"general": {}}, headers={"If-Match": "0" * 64})
    assert stale.status_code == 409
    assert error_of(stale) == ("revision_conflict", "Config revision mismatch")
    assert node.state.revision == before


# ---------------------------------------------------------------------------
# censorship domains as effective.rs leaves them
# ---------------------------------------------------------------------------


async def test_get_config_shows_the_effective_domains(fake_node: Factory) -> None:
    """Names are trimmed, lower-cased (IDNA) and de-duplicated, the primary never repeats in
    ``tls_domains`` and empty entries vanish (``config/load/effective.rs``)."""
    node = fake_node(
        "node-a",
        initial_users={"alice": SECRET_A},
        tls_domain="  Tls.Example.COM ",
        tls_domains=["CDN.example.org", "tls.example.com", "", "cdn.example.org", " b.example "],
    )
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        censorship = data_of(await http.get("/v1/config"))["censorship"]
        assert censorship["tls_domain"] == "tls.example.com"
        assert censorship["tls_domains"] == ["cdn.example.org", "b.example"]
        links = data_of(await http.get("/v1/users/alice"))["links"]
        hex_of = lambda name: name.encode().hex()  # noqa: E731
        assert [link.rsplit(SECRET_A, 1)[1] for link in links["tls"]] == [
            hex_of("tls.example.com"),
            hex_of("cdn.example.org"),
            hex_of("b.example"),
        ]
        assert [entry["domain"] for entry in links["tls_domains"]] == [
            "cdn.example.org",
            "b.example",
        ]


def test_idna_names_become_punycode(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, tls_domain="Пример.РФ")
    assert node.state.tls_domain == "xn--e1afmkfd.xn--p1ai"


@pytest.mark.parametrize("bad", ["a b.example", "a/b", "a\\b", "  "])
def test_a_domain_the_real_config_rejects_is_refused(fake_node: Factory, bad: str) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    before = node.state.revision
    with pytest.raises(ValueError, match=r"valid TLS domain|IDNA"):
        node.state.set_tls_domains("tls.example.com", [bad])
    with pytest.raises(ValueError, match=r"valid TLS domain|IDNA"):
        node.state.set_tls_domains(bad)
    assert node.state.revision == before


# ---------------------------------------------------------------------------
# the file layout of design 1.4: root telemt.toml read-only, access.toml included
# ---------------------------------------------------------------------------

DENIED = "failed to write config: Permission denied (os error 13)"
NOT_ATOMIC = "one mutation may update only one config source file"


async def test_with_every_table_declared_all_mutations_work(env: Env) -> None:
    """The default node: the eight tables of design 10.3 are in ``access.toml``."""
    node, http = env
    assert node.state.declared_tables == frozenset(ACCESS_TABLES)
    created = await http.post(
        "/v1/users",
        json={
            "username": "full",
            "secret": SECRET_C,
            "user_ad_tag": SECRET_A,
            "max_tcp_conns": 1,
            "expiration_rfc3339": "2030-01-01T20:59:00Z",
            "data_quota_bytes": 1,
            "rate_limit_up_bps": 1,
            "max_unique_ips": 1,
            "enabled": False,
        },
    )
    assert created.status_code == 202
    assert (await http.delete("/v1/users/full")).status_code == 202


async def test_mutations_into_undeclared_tables_fail_like_a_write_into_the_root_file(
    fake_node: Factory,
) -> None:
    """The measured session of a real telemt run as an unprivileged user with an ``access.toml``
    that declares only ``[access.users]``."""
    node = fake_node("node-a", initial_users={"base": SECRET_A}, declared_tables=["users"])
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        assert (
            await http.post("/v1/users", json={"username": "alice", "secret": SECRET_B})
        ).status_code == 202
        before = node.state.revision
        for patch in (
            {"user_ad_tag": SECRET_A},
            {"max_tcp_conns": 3},
            {"expiration_rfc3339": "2030-01-01T20:59:00Z"},
            {"data_quota_bytes": 5},
            {"rate_limit_up_bps": 5},
            {"max_unique_ips": 2},
            {"enabled": False},
        ):
            response = await http.patch("/v1/users/alice", json=patch)
            assert response.status_code == 500, patch
            assert error_of(response) == ("internal_error", DENIED)
        disabled = await http.post("/v1/users/alice/disable")
        assert (disabled.status_code, error_of(disabled)) == (500, ("internal_error", DENIED))
        assert node.state.revision == before  # nothing was written
        assert data_of(await http.get("/v1/users/alice"))["enabled"] is True
        # enabling a user who is not disabled writes nothing: the table stays empty and absent
        assert (await http.post("/v1/users/alice/enable")).status_code == 200
        assert (await http.patch("/v1/users/alice", json={"enabled": None})).status_code == 200
        assert node.state.revision == before


async def test_a_mutation_spanning_both_files_is_not_atomic(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"base": SECRET_A}, declared_tables=["users"])
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        before = node.state.revision
        everything = await http.post(
            "/v1/users",
            json={"username": "bob", "secret": SECRET_B, "user_ad_tag": SECRET_A, "enabled": False},
        )
        assert everything.status_code == 409
        assert error_of(everything) == ("config_patch_not_atomic", NOT_ATOMIC)
        secret_and_tag = await http.patch(
            "/v1/users/base", json={"secret": SECRET_C, "user_ad_tag": SECRET_A}
        )
        assert (secret_and_tag.status_code, error_of(secret_and_tag)[0]) == (
            409,
            "config_patch_not_atomic",
        )
        both_root = await http.patch(
            "/v1/users/base", json={"user_ad_tag": SECRET_A, "max_tcp_conns": 3}
        )
        assert (both_root.status_code, error_of(both_root)[0]) == (500, "internal_error")
        assert node.state.revision == before
        assert node.state.usernames == ["base"]


async def test_the_owner_is_resolved_before_the_config_is_validated(fake_node: Factory) -> None:
    """Order measured on the real server: 409 (owner) before 400 (candidate config) before 500."""
    node = fake_node("node-a", initial_users={"base": SECRET_A}, declared_tables=["users"])
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        mixed = await http.post(
            "/v1/users", json={"username": "bob", "rate_limit_up_bps": 0, "rate_limit_down_bps": 0}
        )  # users is declared, user_rate_limits is not: the files differ before anything is checked
        assert (mixed.status_code, error_of(mixed)[0]) == (409, "config_patch_not_atomic")
        # a patch that only touches the undeclared table: the invalid value is a 400, not the 500
        invalid = await http.patch("/v1/users/base", json={"rate_limit_up_bps": 10**12})
        assert (invalid.status_code, error_of(invalid)[0]) == (400, "bad_request")
        valid = await http.patch("/v1/users/base", json={"rate_limit_up_bps": 10})
        assert (valid.status_code, error_of(valid)[0]) == (500, "internal_error")
    declared = fake_node(
        "node-b", initial_users={"base": SECRET_A}, declared_tables=["users", "user_rate_limits"]
    )
    async with declared.http(headers={"Authorization": declared.auth_header or ""}) as http:
        zero = await http.post(
            "/v1/users", json={"username": "bob", "rate_limit_up_bps": 0, "rate_limit_down_bps": 0}
        )
        assert (zero.status_code, error_of(zero)[0]) == (400, "bad_request")


async def test_a_table_that_holds_an_entry_is_in_the_file_even_if_it_was_never_declared(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"base": SECRET_A}, declared_tables=["users"])
    node.state.add_user("alice", SECRET_B, user_ad_tag=SECRET_A)  # an admin edit of the file
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        # user_ad_tags is there now: the API may write it
        assert (
            await http.patch("/v1/users/base", json={"user_ad_tag": SECRET_B})
        ).status_code == 200
        assert (await http.patch("/v1/users/base", json={"user_ad_tag": None})).status_code == 200
        assert (await http.patch("/v1/users/alice", json={"user_ad_tag": None})).status_code == 200
        # now the table is empty and was never declared: nothing to write, nothing to fail
        assert (await http.patch("/v1/users/base", json={"user_ad_tag": None})).status_code == 200
        # and a new entry cannot be written any more
        refused = await http.patch("/v1/users/base", json={"user_ad_tag": SECRET_B})
        assert (refused.status_code, error_of(refused)[0]) == (500, "internal_error")


async def test_deleting_a_user_never_fails_on_the_layout(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"base": SECRET_A}, declared_tables=["users"])
    node.state.add_user("alice", SECRET_B, max_tcp_conns=2, enabled=False)
    async with node.http(headers={"Authorization": node.auth_header or ""}) as http:
        assert (await http.delete("/v1/users/alice")).status_code == 202


def test_an_unknown_table_is_refused(fake_node: Factory) -> None:
    with pytest.raises(ValueError, match="unknown access tables"):
        fake_node("node-a", declared_tables=["users", "user_nonsense"])


def test_out_of_band_edits_and_bulk_loads_ignore_the_layout(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"base": SECRET_A}, declared_tables=[])
    node.state.add_user("alice", SECRET_B, expiration_rfc3339="2030-01-01T20:59:00Z")
    node.state.edit_user("alice", max_tcp_conns=1, enabled=False)
    node.state.bulk_load({"u1": {"secret": SECRET_C, "enabled": False, "user_ad_tag": SECRET_A}})
    assert node.state.usernames == ["alice", "base", "u1"]


async def test_the_client_sees_a_server_error_and_a_retryable_conflict(fake_node: Factory) -> None:
    """How the two layout failures reach the worker: ``500`` backs off, ``409 not atomic`` is
    retried three times at once and then backs off (design 5.4)."""
    node = fake_node("node-a", initial_users={"base": SECRET_A}, declared_tables=["users"])
    client = node.client()
    with pytest.raises(TelemtServerError) as server:
        await client.patch_user("base", {"max_tcp_conns": 1})
    assert (server.value.kind, server.value.status, server.value.code) == (
        "server",
        500,
        "internal_error",
    )
    assert is_retryable(server.value)
    with pytest.raises(TelemtConflict) as conflict:
        await client.create_user("bob", SECRET_B, limits=UserLimits(max_tcp_conns=1))
    assert (conflict.value.status, conflict.value.code) == (409, "config_patch_not_atomic")
    assert not conflict.value.user_exists
    assert is_retryable(conflict.value)
    assert [retry_delay(conflict.value, n, lambda: 0.5) for n in (1, 2, 3)] == [0.0, 0.0, 0.0]
    assert retry_delay(conflict.value, 4, lambda: 0.5) == 5.0
    assert node.state.usernames == ["base"]
