"""The basic flows: create, renew, disable, enable, delete, rotate reach the nodes (design 5.3)."""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest
from sqlalchemy import text

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.engine import write_tx
from mtpanel.domain.desired import NULL_LIMITS_HASH
from mtpanel.timeutil import expiry_ts
from tests.integration.worker_reconciler.conftest import T0, World, secret_of

FUTURE = date(2026, 6, 30)
LATER = date(2026, 12, 31)
FUTURE_Z = "2026-06-30T20:59:00Z"
LATER_Z = "2026-12-31T20:59:00Z"


async def fleet(world: World, *names: str) -> None:
    for name in names or ("alpha", "beta"):
        await world.add_node(name)
    await world.add_probe()


def bodies(world: World, node: str) -> list[tuple[str, str, Any]]:
    """``(method, path, json)`` of the non-GET requests the fake node received."""
    return [(r.method, r.path, r.json) for r in world.nodes[node].requests if r.method != "GET"]


async def bump(world: World, username: str) -> None:
    """What the expiry loop does for a user whose time has come: ``rev += 1``."""
    async with write_tx(world.sm) as session:
        await session.execute(
            text("UPDATE users SET rev = rev + 1 WHERE id = :u"), {"u": world.user_ids[username]}
        )


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------


async def test_create_reaches_every_node_in_one_pass(world: World) -> None:
    await fleet(world)
    await world.create_user("alice", expires_on=FUTURE)
    report = await world.run_pass()
    assert report.blocked is None
    assert report.selected == 4  # alice and _probe on both nodes
    assert (report.synced, report.failed, report.skipped) == (4, 0, 0)
    for node in ("alpha", "beta"):
        view = world.user_on(node, "alice")
        assert view["enabled"] is True
        assert view["expiration_rfc3339"].startswith("2026-06-30T20:59:00")
        assert world.nodes[node].state.secret_of("alice") == secret_of(2)
    assert await world.dirty() == []


async def test_create_is_one_get_and_one_post_per_node(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    await world.run_pass()
    assert world.requests("alpha") == [
        ("GET", "/v1/users/_probe"),  # unknown cache: ask the node first
        ("GET", "/v1/users/alice"),
        ("POST", "/v1/users"),
    ]
    assert bodies(world, "alpha") == [
        (
            "POST",
            "/v1/users",
            {
                "username": "alice",
                "secret": secret_of(2),
                "enabled": True,
                "expiration_rfc3339": FUTURE_Z,
            },
        )
    ]


async def test_a_user_without_expiry_is_created_without_an_expiration_field(
    world: World,
) -> None:
    await fleet(world, "alpha")
    await world.create_user("forever")
    await world.run_pass()
    ((_, _, body),) = bodies(world, "alpha")
    assert "expiration_rfc3339" not in body
    assert world.user_on("alpha", "forever")["expiration_rfc3339"] is None


async def test_the_system_user_is_created_with_its_caps(world: World) -> None:
    await world.add_node("alpha")
    await world.create_user("alice", on_nodes=True)  # the node is never left without a user
    await world.add_probe(on_nodes=False)
    await world.run_pass()
    probe = [b for b in bodies(world, "alpha") if b[2]["username"] == "_probe"]
    assert probe == [
        (
            "POST",
            "/v1/users",
            {
                "username": "_probe",
                "secret": secret_of(2),
                "enabled": True,
                "max_tcp_conns": 16,
                "max_unique_ips": 2,
            },
        )
    ]
    view = world.user_on("alpha", "_probe")
    assert (view["max_tcp_conns"], view["max_unique_ips"]) == (16, 2)


async def test_a_disabled_user_is_created_disabled(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    await world.set_status("alice", "disabled")
    await world.run_pass()
    assert world.user_on("alpha", "alice")["enabled"] is False
    ((_, _, body),) = bodies(world, "alpha")
    assert body["enabled"] is False


async def test_an_already_expired_user_is_created_disabled(world: World) -> None:
    await fleet(world, "alpha")
    world.clock.set(expiry_ts(date(2026, 3, 1)) + 5)
    await world.create_user("late", expires_on=date(2026, 3, 1))
    await world.run_pass()
    assert world.user_on("alpha", "late")["enabled"] is False


async def test_a_user_already_on_the_node_needs_no_mutation(world: World) -> None:
    await fleet(world)
    await world.create_user("alice", expires_on=FUTURE, on_nodes=True)
    report = await world.run_pass()
    assert report.mutations == 0
    assert world.mutations("alpha") == []
    assert world.mutations("beta") == []
    assert await world.dirty() == []
    row = await world.state_row("alpha", "alice")
    assert row["applied_rev"] == 1
    assert row["obs_present"] == 1  # the GET made the observation


async def test_a_pass_with_nothing_dirty_does_nothing(world: World) -> None:
    await fleet(world)
    await world.create_user("alice", on_nodes=True)
    await world.run_pass()
    before = [len(world.nodes[n].requests) for n in ("alpha", "beta")]
    report = await world.run_pass()
    assert (report.selected, report.requests, report.mutations) == (0, 0, 0)
    assert [len(world.nodes[n].requests) for n in ("alpha", "beta")] == before


# ---------------------------------------------------------------------------
# The cached observation avoids the GET
# ---------------------------------------------------------------------------


async def test_a_fresh_cached_observation_is_used_instead_of_a_get(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    await world.run_pass()  # created; the answer is the new observation
    await world.set_expiry("alice", LATER)
    world.nodes["alpha"].requests.clear()
    report = await world.run_pass()
    assert world.requests("alpha") == [("PATCH", "/v1/users/alice")]
    assert report.requests == 1


async def test_a_stale_cached_observation_is_refreshed_with_a_get(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    await world.run_pass()
    await world.set_expiry("alice", LATER)
    world.clock.advance(601)  # the cache is older than ten minutes
    world.nodes["alpha"].requests.clear()
    await world.run_pass()
    assert world.requests("alpha") == [("GET", "/v1/users/alice"), ("PATCH", "/v1/users/alice")]


async def test_a_cache_exactly_ten_minutes_old_is_still_used(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    await world.run_pass()
    await world.set_expiry("alice", LATER)
    world.clock.advance(600)
    world.nodes["alpha"].requests.clear()
    await world.run_pass()
    assert world.requests("alpha") == [("PATCH", "/v1/users/alice")]


# ---------------------------------------------------------------------------
# Renew, disable, enable, delete, rotate: only the differing fields
# ---------------------------------------------------------------------------


async def synced(world: World, **user: Any) -> None:
    await fleet(world)
    await world.create_user("alice", **user)
    await world.run_pass()
    for node in ("alpha", "beta"):
        world.nodes[node].requests.clear()


async def test_renewal_patches_only_the_expiry(world: World) -> None:
    await synced(world, expires_on=FUTURE)
    await world.set_expiry("alice", LATER)
    await world.run_pass()
    for node in ("alpha", "beta"):
        assert bodies(world, node) == [
            ("PATCH", "/v1/users/alice", {"expiration_rfc3339": LATER_Z})
        ]
        assert world.user_on(node, "alice")["expiration_rfc3339"].startswith("2026-12-31T20:59")
    assert await world.dirty() == []


async def test_removing_the_expiry_sends_null(world: World) -> None:
    await synced(world, expires_on=FUTURE)
    await world.set_expiry("alice", None)
    await world.run_pass()
    assert bodies(world, "alpha") == [("PATCH", "/v1/users/alice", {"expiration_rfc3339": None})]
    assert world.user_on("alpha", "alice")["expiration_rfc3339"] is None


async def test_disabling_uses_the_disable_endpoint(world: World) -> None:
    await synced(world, expires_on=FUTURE)
    await world.set_status("alice", "disabled")
    await world.run_pass()
    for node in ("alpha", "beta"):
        assert bodies(world, node) == [("POST", "/v1/users/alice/disable", None)]
        assert world.user_on(node, "alice")["enabled"] is False


async def test_enabling_uses_the_enable_endpoint(world: World) -> None:
    await synced(world, expires_on=FUTURE)
    await world.set_status("alice", "disabled")
    await world.run_pass()
    await world.set_status("alice", "active")
    for node in ("alpha", "beta"):
        world.nodes[node].requests.clear()
    await world.run_pass()
    for node in ("alpha", "beta"):
        assert bodies(world, node) == [("POST", "/v1/users/alice/enable", None)]
        assert world.user_on(node, "alice")["enabled"] is True


async def test_renewing_an_expired_user_patches_the_expiry_and_enables_in_one_call(
    world: World,
) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    await world.run_pass()
    world.clock.set(expiry_ts(FUTURE) + 10)
    await bump(world, "alice")  # the expiry loop's rev bump
    await world.run_pass()
    assert world.user_on("alpha", "alice")["enabled"] is False  # the cut
    world.nodes["alpha"].requests.clear()
    await world.set_expiry("alice", LATER)
    await world.run_pass()
    assert bodies(world, "alpha") == [
        ("PATCH", "/v1/users/alice", {"enabled": True, "expiration_rfc3339": LATER_Z})
    ]
    view = world.user_on("alpha", "alice")
    assert view["enabled"] is True


async def test_delete_removes_the_user_from_every_node(world: World) -> None:
    await synced(world, expires_on=FUTURE)
    await world.delete_user("alice")
    await world.run_pass()
    for node in ("alpha", "beta"):
        assert bodies(world, node) == [("DELETE", "/v1/users/alice", None)]
        assert "alice" not in world.usernames_on(node)
        row = await world.state_row(node, "alice")
        assert row["obs_present"] == 0
    assert await world.dirty() == []


async def test_deleting_a_user_the_node_never_had_needs_no_request(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("ghost")
    await world.delete_user("ghost")
    # the pair's cache is unknown: a DELETE is sent and its 404 is a success
    report = await world.run_pass()
    assert report.failed == 0
    assert ("DELETE", "/v1/users/ghost") in world.requests("alpha")
    assert await world.dirty() == []


async def test_a_fresh_cache_that_says_absent_saves_the_delete(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("ghost")
    await world.delete_user("ghost")
    async with write_tx(world.sm) as session:
        await session.execute(
            text("UPDATE node_user_state SET obs_present = 0, obs_at = :t WHERE user_id = :u"),
            {"t": T0, "u": world.user_ids["ghost"]},
        )
    await world.run_pass()
    assert all(path != "/v1/users/ghost" for _m, path in world.requests("alpha"))
    assert await world.dirty() == []


async def test_secret_rotation_sends_the_new_secret(world: World) -> None:
    await synced(world, expires_on=FUTURE)
    new = "abcdefabcdefabcdefabcdefabcdefab"
    await world.rotate("alice", new)
    await world.run_pass()
    for node in ("alpha", "beta"):
        assert bodies(world, node) == [("PATCH", "/v1/users/alice", {"secret": new})]
        assert world.nodes[node].state.secret_of("alice") == new
    row = await world.state_row("alpha", "alice")
    assert row["obs_secret_fp"] == secret_fingerprint(new)


async def test_an_unobservable_secret_is_never_patched(world: World) -> None:
    # a node without fake-TLS links: telemt returns no secret, the fingerprint is unknown
    await world.add_node("alpha", modes=(False, False, False))
    await world.add_probe()
    await world.create_user("alice", expires_on=FUTURE, on_nodes=True)
    await world.run_pass()
    await world.rotate("alice", "abcdefabcdefabcdefabcdefabcdefab")
    world.nodes["alpha"].requests.clear()
    await world.run_pass()
    assert bodies(world, "alpha") == []  # nothing differs that can be seen
    row = await world.state_row("alpha", "alice")
    assert row["obs_secret_fp"] is None
    assert row["applied_rev"] == 2


async def test_limits_found_on_a_node_are_cleared_with_a_get_observation(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    world.put_on_node("alpha", "alice", secret=secret_of(2), expires_at=expiry_ts(FUTURE),
                      max_tcp_conns=5, data_quota_bytes=1000)  # fmt: skip
    await world.run_pass()
    assert bodies(world, "alpha") == [
        ("PATCH", "/v1/users/alice", {"max_tcp_conns": None, "data_quota_bytes": None})
    ]
    view = world.user_on("alpha", "alice")
    assert (view["max_tcp_conns"], view["data_quota_bytes"]) == (None, None)


async def test_limits_with_a_cached_hash_clear_all_six_fields(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    world.put_on_node("alpha", "alice", secret=secret_of(2), expires_at=expiry_ts(FUTURE),
                      max_tcp_conns=5)  # fmt: skip
    async with write_tx(world.sm) as session:  # what the full poll stored: a hash, no values
        await session.execute(
            text(
                "UPDATE node_user_state SET obs_present = 1, obs_enabled = 1, "
                "obs_expires_at = :e, obs_secret_fp = :fp, obs_limits_hash = :h, "
                "obs_in_runtime = 1, obs_at = :t WHERE user_id = :u"
            ),
            {
                "e": expiry_ts(FUTURE),
                "fp": secret_fingerprint(secret_of(2)),
                "h": "f" * 64,
                "t": T0,
                "u": world.user_ids["alice"],
            },
        )
    await world.run_pass()
    ((method, path, body),) = bodies(world, "alpha")
    assert (method, path) == ("PATCH", "/v1/users/alice")
    assert body == dict.fromkeys(
        (
            "user_ad_tag",
            "max_tcp_conns",
            "data_quota_bytes",
            "rate_limit_up_bps",
            "rate_limit_down_bps",
            "max_unique_ips",
        )
    )
    assert world.user_on("alpha", "alice")["max_tcp_conns"] is None
    assert (await world.state_row("alpha", "alice"))["obs_limits_hash"] == NULL_LIMITS_HASH


# ---------------------------------------------------------------------------
# The result is recorded
# ---------------------------------------------------------------------------


async def test_success_records_the_applied_state_and_the_observation(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    world.clock.advance(7)
    await world.run_pass()
    row = await world.state_row("alpha", "alice")
    assert row["applied_rev"] == 1
    assert row["applied_hash"] is not None
    assert (row["attempts"], row["last_error"], row["last_error_class"]) == (0, None, None)
    assert row["next_attempt_at"] is None
    assert row["last_applied_at"] == T0 + 7
    assert (row["obs_present"], row["obs_enabled"]) == (1, 1)
    assert row["obs_expires_at"] == expiry_ts(FUTURE)
    assert row["obs_secret_fp"] == secret_fingerprint(secret_of(2))
    assert row["obs_limits_hash"] == NULL_LIMITS_HASH
    assert row["obs_at"] == T0 + 7
    node = await world.node_row("alpha")
    assert node["last_own_revision"] == world.nodes["alpha"].state.revision


async def test_last_own_revision_follows_every_mutation(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    await world.run_pass()
    first = (await world.node_row("alpha"))["last_own_revision"]
    await world.set_expiry("alice", LATER)
    await world.run_pass()
    second = (await world.node_row("alpha"))["last_own_revision"]
    assert first != second
    assert second == world.nodes["alpha"].state.revision


async def test_a_user_changed_while_a_request_is_in_flight_stays_dirty(world: World) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    node = world.nodes["alpha"]
    original = node.transport.handle_async_request
    fired = False

    async def edit_during_request(request: Any) -> Any:
        nonlocal fired
        if request.method == "POST" and request.url.path == "/v1/users" and not fired:
            fired = True
            await world.set_expiry("alice", LATER)  # a renewal lands while the POST is on the wire
        return await original(request)

    node.transport.handle_async_request = edit_during_request  # type: ignore[method-assign]
    await world.run_pass()
    row = await world.state_row("alpha", "alice")
    assert row["applied_rev"] == 1  # the revision that was applied, not the new one
    assert await world.dirty() == [("alpha", "alice")]
    node.transport.handle_async_request = original  # type: ignore[method-assign]
    await world.run_pass()
    assert world.user_on("alpha", "alice")["expiration_rfc3339"].startswith("2026-12-31")
    assert await world.dirty() == []


@pytest.mark.parametrize("status", ["disabled", "active"])
async def test_the_cut_of_an_expired_user_uses_disable(world: World, status: str) -> None:
    await fleet(world, "alpha")
    await world.create_user("alice", expires_on=FUTURE)
    await world.run_pass()
    world.clock.set(expiry_ts(FUTURE))  # exactly the second of the expiry
    await bump(world, "alice")
    if status == "disabled":
        await world.set_status("alice", "disabled")
    world.nodes["alpha"].requests.clear()
    await world.run_pass()
    assert bodies(world, "alpha") == [("POST", "/v1/users/alice/disable", None)]
