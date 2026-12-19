"""Errors and retries (design 5.4): every row of the table, per pair and per node."""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest
from sqlalchemy import text

from mtpanel.db.engine import write_tx
from mtpanel.domain.desired import NULL_LIMITS_HASH
from mtpanel.timeutil import expiry_ts
from tests.integration.worker_reconciler.conftest import T0, World, secret_of

FUTURE = date(2026, 6, 30)


async def one_node(world: World, *, users: int = 3, **node_kwargs: Any) -> None:
    await world.add_node("alpha", **node_kwargs)
    await world.add_probe()
    for index in range(users):
        await world.create_user(f"u{index}", expires_on=FUTURE)


def calls(world: World, node: str = "alpha") -> int:
    """Requests that reached the node's transport (the failing ones included)."""
    return len(world.counters[node].calls)


# ---------------------------------------------------------------------------
# transport / server: backoff for the pair and a hold on the node
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["down", "http_503", "drop"])
async def test_a_failing_node_costs_one_request_per_pass_and_keeps_its_rows_dirty(
    world: World, kind: str
) -> None:
    await one_node(world)
    node = world.nodes["alpha"]
    match kind:
        case "down":
            node.failures.down()
        case "http_503":
            node.failures.http_error(503, "maestro_unavailable")
        case "drop":
            node.failures.drop()
    report = await world.run_pass()
    assert calls(world) == 1  # the first request failed; the other pairs were not even tried
    assert (report.failed, report.synced) == (1, 0)
    assert report.nodes[0].stopped == ("server" if kind == "http_503" else "transport")
    assert len(await world.dirty()) == 4  # nothing was lost
    row = await world.state_row("alpha", "_probe")
    assert row["attempts"] == 1
    assert row["next_attempt_at"] == T0 + 5
    assert row["last_error_class"] == ("server" if kind == "http_503" else "transport")


async def test_the_hold_backs_off_exponentially_and_then_probes_with_one_request(
    world: World,
) -> None:
    await one_node(world)
    world.nodes["alpha"].failures.down()
    waits = []
    previous = None
    for _ in range(40):
        before = calls(world)
        await world.run_pass()
        if calls(world) > before:
            if previous is not None:
                waits.append(world.clock.now() - previous)
            previous = world.clock.now()
            assert calls(world) == before + 1
        world.clock.advance(1)
    assert waits[:7] == [5, 10, 20, 40, 80, 160, 320][: len(waits[:7])]
    assert waits[:3] == [5, 10, 20]


async def test_the_hold_is_capped_at_ten_minutes(world: World) -> None:
    await one_node(world)
    world.nodes["alpha"].failures.down()
    node_id = world.node_ids["alpha"]
    waits = []
    for _ in range(12):
        await world.run_pass()
        wait = world.reconciler._holds[node_id].until - world.clock.now()
        waits.append(wait)
        world.clock.advance(wait)
    assert waits == [5, 10, 20, 40, 80, 160, 320, 600, 600, 600, 600, 600]


async def test_other_nodes_are_not_held_back_by_a_dead_one(world: World) -> None:
    await world.add_node("alpha")
    await world.add_node("beta")
    await world.add_probe()
    await world.create_user("alice", expires_on=FUTURE)
    world.nodes["alpha"].failures.down()
    report = await world.run_pass()
    assert world.user_on("beta", "alice")["enabled"] is True
    assert [n.stopped for n in report.nodes] == ["transport", None]
    assert report.synced == 2  # alice and _probe on beta


async def test_a_dead_nodes_pairs_do_not_starve_the_healthy_node(world: World) -> None:
    await world.add_node("alpha")
    await world.add_node("beta")
    await world.add_probe()
    for index in range(30):
        await world.create_user(f"u{index:02d}", expires_on=FUTURE)
    world.nodes["alpha"].failures.down()
    world.reconciler = world.make_reconciler(limit=20)
    await world.run_pass()  # alpha fails and is held
    await world.run_pass()  # the limit is spent on beta only
    assert len(world.usernames_on("beta")) >= 19


async def test_a_recovered_node_catches_up_at_once(world: World) -> None:
    await one_node(world, users=5)
    handle = world.nodes["alpha"].failures.down()
    await world.run_pass()
    world.clock.advance(5)
    await world.run_pass()  # still down: the hold doubles
    handle.remove()
    world.clock.advance(10)
    reports = await world.settle()
    assert await world.dirty() == []
    assert len(world.usernames_on("alpha")) == 6
    assert world.reconciler.held_nodes(world.clock.now()) == frozenset()
    assert sum(r.failed for r in reports) == 0


async def test_recovery_releases_the_waits_of_the_probing_pairs(world: World) -> None:
    await one_node(world, users=3)
    handle = world.nodes["alpha"].failures.down()
    for _ in range(6):
        await world.run_pass()
        world.clock.advance(
            world.reconciler._holds[world.node_ids["alpha"]].until - world.clock.now()
        )
    probe_wait = (await world.state_row("alpha", "_probe"))["next_attempt_at"]
    assert probe_wait is not None
    handle.remove()
    world.clock.set(world.reconciler._holds[world.node_ids["alpha"]].until)
    await world.run_pass()  # the probe succeeds, the waits of node-level errors are released
    assert (await world.state_row("alpha", "_probe"))["next_attempt_at"] is None
    await world.settle()
    assert await world.dirty() == []


async def test_a_server_error_of_one_endpoint_still_ends_the_nodes_pass(world: World) -> None:
    await one_node(world)
    world.nodes["alpha"].failures.http_error(500, "internal_error", endpoint="POST /v1/users")
    report = await world.run_pass()
    assert report.nodes[0].stopped == "server"
    assert report.failed == 1


async def test_the_answer_lost_after_the_node_applied_the_change_is_harmless(
    world: World,
) -> None:
    await one_node(world, users=1)
    handle = world.nodes["alpha"].failures.drop(when="after", endpoint="POST /v1/users", times=1)
    await world.run_pass()
    assert handle.hits == 1
    assert "u0" in world.usernames_on("alpha")  # applied
    assert await world.dirty() == [("alpha", "u0")]
    world.clock.advance(10)
    await world.settle()
    assert await world.dirty() == []
    posts = [m for m in world.mutations("alpha") if m == ("POST", "/v1/users")]
    assert len(posts) == 2  # _probe's and u0's: nothing was created twice
    assert world.usernames_on("alpha").count("u0") == 1


async def test_a_hanging_node_ends_by_the_clients_deadline(world: World) -> None:
    world.with_timeouts(0.2)
    await one_node(world, users=1)
    world.nodes["alpha"].failures.hang()
    report = await world.run_pass()
    assert report.nodes[0].stopped == "transport"
    row = await world.state_row("alpha", "_probe")
    assert row["last_error_class"] == "transport"
    assert "timeout" in (row["last_error"] or "")


# ---------------------------------------------------------------------------
# auth and read-only
# ---------------------------------------------------------------------------


async def test_an_authorization_failure_marks_the_node_as_error_and_waits_ten_minutes(
    world: World,
) -> None:
    await one_node(world)
    world.nodes["alpha"].failures.unauthorized()
    report = await world.run_pass()
    assert report.auth_error_nodes == (world.node_ids["alpha"],)
    assert (await world.node_row("alpha"))["status"] == "error"
    row = await world.state_row("alpha", "_probe")
    assert (row["last_error_class"], row["next_attempt_at"]) == ("auth", T0 + 600)
    assert calls(world) == 1
    world.clock.advance(599)
    report = await world.run_pass()
    assert report.selected == 0  # the node is left alone for ten minutes
    assert calls(world) == 1


async def test_after_ten_minutes_an_error_node_is_probed_again(world: World) -> None:
    await one_node(world)
    handle = world.nodes["alpha"].failures.unauthorized()
    await world.run_pass()
    world.clock.advance(600)
    await world.run_pass()
    assert calls(world) == 2
    handle.remove()
    world.clock.advance(1200)
    await world.settle()
    assert await world.dirty() == []
    assert (await world.node_row("alpha"))["status"] == "error"  # the poller restores `active`


async def test_a_403_other_than_read_only_is_an_authorization_failure(world: World) -> None:
    await one_node(world)
    world.nodes["alpha"].failures.forbidden("forbidden")
    report = await world.run_pass()
    assert report.auth_error_nodes == (world.node_ids["alpha"],)


async def test_the_previous_credential_is_used_during_a_rotation(world: World) -> None:
    await one_node(world, users=1)
    node = world.nodes["alpha"]
    old_header = node.auth_header
    assert old_header is not None
    node.state.set_auth_header(old_header)  # the node still expects the old value
    from mtpanel.domain.nodes import api_auth_context

    async with write_tx(world.sm) as session:
        await session.execute(
            text("UPDATE nodes SET api_auth_enc = :new, api_auth_prev_enc = :old WHERE id = :id"),
            {
                "new": world.box.seal(
                    "brand-new-auth-header", api_auth_context(world.node_ids["alpha"])
                ),
                "old": world.box.seal(old_header, api_auth_context(world.node_ids["alpha"])),
                "id": world.node_ids["alpha"],
            },
        )
    report = await world.run_pass()
    assert report.failed == 0
    assert (await world.node_row("alpha"))["status"] == "active"
    assert {r.authorization for r in node.requests if r.method == "POST"} == {old_header}
    assert "u0" in world.usernames_on("alpha")


async def test_both_credentials_rejected_is_an_authorization_failure(world: World) -> None:
    await one_node(world, users=1)
    from mtpanel.domain.nodes import api_auth_context

    async with write_tx(world.sm) as session:
        await session.execute(
            text("UPDATE nodes SET api_auth_enc = :new, api_auth_prev_enc = :old WHERE id = :id"),
            {
                "new": world.box.seal("wrong-one-aaaa", api_auth_context(world.node_ids["alpha"])),
                "old": world.box.seal("wrong-two-bbbb", api_auth_context(world.node_ids["alpha"])),
                "id": world.node_ids["alpha"],
            },
        )
    report = await world.run_pass()
    assert report.auth_error_nodes == (world.node_ids["alpha"],)
    assert (await world.node_row("alpha"))["status"] == "error"


async def test_a_read_only_node_is_reported_and_left_alone_for_ten_minutes(
    world: World,
) -> None:
    await one_node(world)
    world.nodes["alpha"].state.set_read_only(True)
    report = await world.run_pass()
    assert report.read_only_nodes == (world.node_ids["alpha"],)
    assert report.auth_error_nodes == ()
    assert (await world.node_row("alpha"))["status"] == "active"  # its own problem, not auth
    row = await world.state_row("alpha", "u0")  # _probe is already on the node: no mutation
    assert (row["last_error_class"], row["next_attempt_at"]) == ("read_only", T0 + 600)
    before = calls(world)
    for _ in range(5):
        world.clock.advance(60)
        await world.run_pass()
    assert calls(world) == before  # not retried hot


async def test_a_node_that_is_no_longer_read_only_recovers_once_switched_back(world: World) -> None:
    await one_node(world, users=2)
    world.nodes["alpha"].state.set_read_only(True)
    await world.run_pass()
    # the refusal sent the node back to observe (it will not be written to until the admin says)
    assert (await world.node_row("alpha"))["mode"] == "observe"
    world.nodes["alpha"].state.set_read_only(False)
    world.clock.advance(600)
    await world.settle()
    assert await world.dirty() != []
    async with write_tx(world.sm) as session:
        await session.execute(
            text("UPDATE nodes SET mode = 'managed' WHERE id = :id"),
            {"id": world.node_ids["alpha"]},
        )
    await world.settle()
    assert await world.dirty() == []


async def test_an_unusable_credential_is_reported_per_node(world: World) -> None:
    await one_node(world, users=1)
    async with write_tx(world.sm) as session:
        await session.execute(
            text("UPDATE nodes SET api_auth_enc = :junk WHERE id = :id"),
            {"junk": b"not a sealed value at all", "id": world.node_ids["alpha"]},
        )
    report = await world.run_pass()
    assert report.nodes[0].stopped == "credential"
    row = await world.state_row("alpha", "_probe")
    assert (row["last_error_class"], row["next_attempt_at"]) == ("credential", T0 + 600)
    assert calls(world) == 0
    assert "not a sealed" not in (row["last_error"] or "")


# ---------------------------------------------------------------------------
# bad_request and conflict: per pair, the pass goes on
# ---------------------------------------------------------------------------


async def test_a_400_retries_every_ten_minutes_and_does_not_stop_the_other_pairs(
    world: World,
) -> None:
    await one_node(world, users=3)
    world.nodes["alpha"].failures.http_error(400, "bad_request", endpoint="POST /v1/users", times=1)
    report = await world.run_pass()
    assert report.failed == 1
    assert report.synced == 3  # the other pairs went through
    failed = [u for u in ("_probe", "u0", "u1", "u2") if u not in world.usernames_on("alpha")]
    assert len(failed) == 1
    row = await world.state_row("alpha", failed[0])
    assert (row["last_error_class"], row["attempts"], row["next_attempt_at"]) == (
        "bad_request",
        1,
        T0 + 600,
    )
    world.clock.advance(599)
    assert (await world.run_pass()).selected == 0
    world.clock.advance(1)
    await world.run_pass()
    assert await world.dirty() == []


@pytest.mark.parametrize("code", ["revision_conflict", "config_patch_not_atomic"])
async def test_a_conflict_is_retried_three_times_at_once_then_with_backoff(
    world: World, code: str
) -> None:
    await one_node(world, users=1)
    world.nodes["alpha"].failures.conflict(code, endpoint="POST /v1/users", times=4)
    schedule = []
    for _ in range(4):
        await world.run_pass()
        row = await world.state_row("alpha", "u0")
        schedule.append((row["attempts"], row["next_attempt_at"] - world.clock.now()))
    assert schedule == [(1, 0), (2, 0), (3, 0), (4, 5)]
    assert (await world.run_pass()).selected == 0  # waiting five seconds now
    world.clock.advance(5)
    await world.run_pass()
    assert await world.dirty() == []
    row = await world.state_row("alpha", "u0")
    assert (row["attempts"], row["last_error"]) == (0, None)


async def test_the_last_user_of_a_node_cannot_be_deleted_and_waits_ten_minutes(
    world: World,
) -> None:
    await world.add_node("alpha")
    await world.create_user("solo", expires_on=FUTURE, on_nodes=True)
    await world.run_pass()
    await world.delete_user("solo")
    await world.run_pass()
    row = await world.state_row("alpha", "solo")
    assert (row["last_error_class"], row["next_attempt_at"]) == ("conflict", T0 + 600)
    assert "solo" in world.usernames_on("alpha")
    assert (await world.node_row("alpha"))["status"] == "active"
    before = calls(world)
    world.clock.advance(300)
    await world.run_pass()
    assert calls(world) == before


# ---------------------------------------------------------------------------
# user_exists, stale caches
# ---------------------------------------------------------------------------


def about(world: World, username: str) -> list[tuple[str, str, int]]:
    """``(method, path, status)`` of the requests that concern ``username``."""
    return [
        (r.method, r.path, r.status)
        for r in world.nodes["alpha"].requests
        if r.path.endswith(f"/{username}")
        or r.path.startswith(f"/v1/users/{username}/")
        or (isinstance(r.json, dict) and r.json.get("username") == username)
    ]


async def cache_says(world: World, username: str, **columns: Any) -> None:
    sets = ", ".join(f"{name} = :{name}" for name in columns)
    async with write_tx(world.sm) as session:
        await session.execute(
            text(f"UPDATE node_user_state SET {sets}, obs_at = :obs_at WHERE user_id = :uid"),
            {**columns, "obs_at": T0, "uid": world.user_ids[username]},
        )


async def test_user_exists_on_create_falls_back_to_get_and_patch(world: World) -> None:
    await one_node(world, users=0)
    await world.create_user("alice", expires_on=FUTURE)
    # the node got the user behind our back, with another expiry; our cache says "absent"
    world.put_on_node("alpha", "alice", secret=secret_of(2), expires_at=expiry_ts(date(2026, 3, 1)))
    await cache_says(world, "alice", obs_present=0)
    world.nodes["alpha"].requests.clear()
    await world.run_pass()
    assert about(world, "alice") == [
        ("POST", "/v1/users", 409),
        ("GET", "/v1/users/alice", 200),
        ("PATCH", "/v1/users/alice", 200),
    ]
    assert world.user_on("alpha", "alice")["expiration_rfc3339"].startswith("2026-06-30")
    assert await world.dirty() == []


async def test_user_exists_with_identical_data_needs_no_patch(world: World) -> None:
    await one_node(world, users=0)
    await world.create_user("alice", expires_on=FUTURE)
    world.put_on_node("alpha", "alice", secret=secret_of(2), expires_at=expiry_ts(FUTURE))
    await cache_says(world, "alice", obs_present=0)
    world.nodes["alpha"].requests.clear()
    await world.run_pass()
    assert about(world, "alice") == [("POST", "/v1/users", 409), ("GET", "/v1/users/alice", 200)]
    assert await world.dirty() == []
    row = await world.state_row("alpha", "alice")
    assert (row["obs_present"], row["obs_enabled"], row["applied_rev"]) == (1, 1, 1)


async def test_user_exists_with_another_secret_patches_the_secret(world: World) -> None:
    await one_node(world, users=0)
    await world.create_user("alice", expires_on=FUTURE)
    world.put_on_node("alpha", "alice", secret="f" * 32, expires_at=expiry_ts(FUTURE))
    await cache_says(world, "alice", obs_present=0)
    world.nodes["alpha"].requests.clear()
    await world.run_pass()
    patch = [r for r in world.nodes["alpha"].requests if r.method == "PATCH"]
    assert [r.json for r in patch] == [{"secret": secret_of(2)}]
    assert world.nodes["alpha"].state.secret_of("alice") == secret_of(2)


async def test_a_stale_cache_that_says_present_leads_to_a_create_after_the_404(
    world: World,
) -> None:
    await one_node(world, users=0)
    await world.create_user("alice", expires_on=FUTURE)
    await world.set_status("alice", "disabled")
    # the cache claims the node holds alice, enabled; the node has never heard of her
    await cache_says(
        world,
        "alice",
        obs_present=1,
        obs_enabled=1,
        obs_expires_at=expiry_ts(FUTURE),
        obs_limits_hash=NULL_LIMITS_HASH,
        obs_in_runtime=1,
    )
    world.nodes["alpha"].requests.clear()
    await world.run_pass()
    assert about(world, "alice") == [
        ("POST", "/v1/users/alice/disable", 404),
        ("POST", "/v1/users", 202),
    ]
    assert world.user_on("alpha", "alice")["enabled"] is False
    assert await world.dirty() == []


# ---------------------------------------------------------------------------
# A node that cannot be made to match
# ---------------------------------------------------------------------------


async def test_a_pair_that_still_differs_after_the_retry_is_reported_not_looped(
    world: World,
) -> None:
    # the node's config holds a global per-user limit: telemt shows it on every user
    await world.add_node("alpha", global_max_tcp_conns=3)
    await world.create_user("alice", expires_on=FUTURE, on_nodes=True)
    world.nodes["alpha"].requests.clear()
    report = await world.run_pass()
    patches = [r for r in world.nodes["alpha"].requests if r.method == "PATCH"]
    assert len(patches) == 2  # the planned call and "repeat once immediately", never a third
    assert report.failed == 1
    row = await world.state_row("alpha", "alice")
    assert row["last_error_class"] == "not_converged"
    assert (row["attempts"], row["applied_rev"]) == (1, 0)
    assert row["next_attempt_at"] == T0 + 5
    assert row["obs_present"] == 1  # the observation was still refreshed
    world.clock.advance(5)
    await world.run_pass()
    row = await world.state_row("alpha", "alice")
    assert (row["attempts"], row["next_attempt_at"]) == (2, T0 + 5 + 10)


# ---------------------------------------------------------------------------
# 202 and the runtime lag
# ---------------------------------------------------------------------------


async def test_a_202_create_is_a_success_and_starts_the_runtime_lag_clock(world: World) -> None:
    await one_node(world, users=1, runtime_lag_seconds=30)
    world.clock.advance(3)
    await world.run_pass()
    node = world.nodes["alpha"]
    created = [r for r in node.requests if r.method == "POST" and r.path == "/v1/users"]
    assert {r.status for r in created} == {202}
    row = await world.state_row("alpha", "u0")
    assert row["applied_rev"] == 1
    assert (row["obs_in_runtime"], row["not_in_runtime_since"]) == (0, T0 + 3)
    assert (row["attempts"], row["last_error"]) == (0, None)


async def test_the_runtime_lag_clock_keeps_its_start_across_further_answers(world: World) -> None:
    await one_node(world, users=1, runtime_lag_seconds=60)
    await world.run_pass()
    first = (await world.state_row("alpha", "u0"))["not_in_runtime_since"]
    world.clock.advance(10)
    await world.set_expiry("u0", date(2026, 12, 31))
    await world.run_pass()
    row = await world.state_row("alpha", "u0")
    assert row["not_in_runtime_since"] == first
    world.clock.advance(60)
    await world.set_expiry("u0", date(2027, 1, 31))
    await world.run_pass()
    row = await world.state_row("alpha", "u0")
    assert (row["obs_in_runtime"], row["not_in_runtime_since"]) == (1, None)


async def test_a_202_delete_is_a_success(world: World) -> None:
    await one_node(world, users=2, runtime_lag_seconds=30)
    await world.run_pass()
    world.clock.advance(60)  # past the lag: the runtime now holds the users
    await world.delete_user("u0")
    world.nodes["alpha"].requests.clear()
    await world.run_pass()
    deletes = [r for r in world.nodes["alpha"].requests if r.method == "DELETE"]
    assert [r.status for r in deletes] == [202]
    row = await world.state_row("alpha", "u0")
    assert (row["obs_present"], row["applied_rev"]) == (0, 2)
    assert (await world.dirty()) == []


async def test_a_201_answer_is_also_a_success(world: World) -> None:
    await one_node(world, users=1, late_watcher=False)
    await world.run_pass()
    created = [
        r for r in world.nodes["alpha"].requests if r.method == "POST" and r.path == "/v1/users"
    ]
    assert {r.status for r in created} == {201}
    assert (await world.state_row("alpha", "u0"))["obs_in_runtime"] == 1
