# ruff: noqa: F401, F811  (fixtures are imported and used as parameters)
"""TelemtClient against the fake telemt: every method, the user lifecycle, revisions, 202, the
statistics endpoints and the counters that must (not) reset.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta, timezone
from itertools import pairwise
from typing import Any

import pytest

from mtpanel.crypto import secret_fingerprint
from mtpanel.telemt import (
    Reply,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    UserLimits,
    is_retryable,
    retry_delay,
)
from mtpanel.timeutil import FakeClock, expiry_ts, to_telemt_rfc3339
from tests.integration.fake_telemt import SECRET_A, SECRET_B, SECRET_C
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode

Factory = Callable[..., FakeNode]
EXPIRY = 1792270740  # 2026-10-17T20:59:00Z, 23:59 Moscow time


# ---------------------------------------------------------------------------
# create / get / list
# ---------------------------------------------------------------------------


async def test_create_user_roundtrip(fake_node: Factory) -> None:
    node = fake_node("node-a")
    client = node.client()
    reply = await client.create_user("alice", SECRET_A, expiration=EXPIRY)
    # telemt answers a create before its file watcher applied it: 202, in_runtime=false
    assert reply.status == 202
    assert reply.runtime_pending is True
    assert reply.auth_slot == "current"
    assert reply.revision == node.state.revision
    user = reply.data
    assert (user.username, user.enabled, user.in_runtime) == ("alice", True, False)
    assert user.expires_at == EXPIRY
    assert user.expiration_rfc3339 == "2026-10-17T20:59:00+00:00"
    assert user.observed_secret_fp() == secret_fingerprint(SECRET_A)
    assert user.observed_secret_fp("tls.example.com") == secret_fingerprint(SECRET_A)
    assert (user.current_connections, user.total_octets) == (0, 0)
    request = node.requests[0]
    assert (request.method, request.path) == ("POST", "/v1/users")
    assert request.authorization == node.auth_header
    assert request.json == {
        "username": "alice",
        "secret": SECRET_A,
        "enabled": True,
        "expiration_rfc3339": "2026-10-17T20:59:00Z",
    }
    assert node.state.persisted_snapshot()["access"]["user_expirations"] == {
        "alice": "2026-10-17T20:59:00Z"
    }


@pytest.mark.parametrize(
    "expiration",
    [
        EXPIRY,
        datetime(2026, 10, 17, 20, 59, tzinfo=UTC),
        datetime(2026, 10, 17, 20, 59),
        datetime(2026, 10, 17, 23, 59, tzinfo=timezone(timedelta(hours=3))),
        "2026-10-17T20:59:00Z",
        "2026-10-17T20:59:00+00:00",
        "2026-10-17T23:59:00+03:00",
    ],
)
async def test_every_spelling_of_an_expiry_ends_up_as_the_same_instant(
    fake_node: Factory, expiration: object
) -> None:
    node = fake_node("node-a")
    reply = await node.client().create_user("alice", SECRET_A, expiration=expiration)  # type: ignore[arg-type]
    assert reply.data.expires_at == EXPIRY
    assert node.requests[0].json["expiration_rfc3339"] == "2026-10-17T20:59:00Z"
    assert expiry_ts(datetime(2026, 10, 17).date()) == EXPIRY


async def test_create_without_expiry_sends_none(fake_node: Factory) -> None:
    node = fake_node("node-a")
    reply = await node.client().create_user("alice", SECRET_A)
    assert reply.data.expires_at is None
    assert "expiration_rfc3339" not in node.requests[0].json


async def test_create_disabled_with_limits(fake_node: Factory) -> None:
    node = fake_node("node-a")
    limits = UserLimits(max_tcp_conns=16, max_unique_ips=2, data_quota_bytes=10**9)
    reply = await node.client().create_user("sys", SECRET_B, enabled=False, limits=limits)
    user = reply.data
    assert user.enabled is False
    assert (user.max_tcp_conns, user.max_unique_ips, user.data_quota_bytes) == (16, 2, 10**9)
    assert node.requests[0].json["enabled"] is False


async def test_create_with_one_rate_limit_direction(fake_node: Factory) -> None:
    node = fake_node("node-a")
    reply = await node.client().create_user(
        "alice", SECRET_A, limits=UserLimits(rate_limit_up_bps=500)
    )
    assert (reply.data.rate_limit_up_bps, reply.data.rate_limit_down_bps) == (500, None)


async def test_a_zero_rate_limit_alone_is_rejected_by_the_node_as_a_bad_request(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a")
    with pytest.raises(TelemtError) as caught:
        await node.client().create_user("alice", SECRET_A, limits=UserLimits(rate_limit_up_bps=0))
    assert caught.value.kind == "bad_request"
    assert node.state.usernames == []


async def test_create_duplicate_is_a_conflict_that_is_not_retried(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    before = node.state.revision
    with pytest.raises(TelemtConflict) as caught:
        await client.create_user("alice", SECRET_B)
    error = caught.value
    assert error.user_exists
    assert error.status == 409
    assert not is_retryable(error)
    assert retry_delay(error, 1, lambda: 0.5) is None
    assert node.state.revision == before
    assert node.state.secret_of("alice") == SECRET_A


async def test_get_user_returns_the_reply_or_none(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    found = await client.user("alice")
    assert found is not None
    assert found.data.username == "alice"
    assert found.revision == node.state.revision
    assert found.status == 200
    assert await client.user("nobody") is None
    assert await client.user("Alice") is None  # names are case-sensitive


async def test_users_are_listed_sorted_with_the_current_revision(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"zed": SECRET_A, "alice": SECRET_B, "mid": SECRET_C})
    reply = await node.client().users()
    assert [u.username for u in reply.data] == ["alice", "mid", "zed"]
    assert reply.revision == node.state.revision
    assert reply.status == 200
    assert isinstance(reply.data, tuple)


async def test_an_empty_node_lists_no_users(fake_node: Factory) -> None:
    reply = await fake_node("node-a").client().users()
    assert reply.data == ()


async def test_the_node_side_secret_is_observable_for_every_listed_user(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    users = (await node.client().users()).data
    assert {u.username: u.observed_secret_fp() for u in users} == {
        "alice": secret_fingerprint(SECRET_A),
        "bob": secret_fingerprint(SECRET_B),
    }


async def test_a_node_with_fake_tls_off_leaves_the_secret_unobservable(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, modes=(True, True, False))
    user = (await node.client().user("alice")).data  # type: ignore[union-attr]
    assert user.links.tls == ()
    assert user.observed_secret() is None
    assert user.observed_secret_fp() is None


async def test_the_secret_is_found_when_the_node_serves_several_domains(fake_node: Factory) -> None:
    node = fake_node(
        "node-a",
        initial_users={"alice": SECRET_A},
        tls_domain="a.example.com",
        tls_domains=["b.example.com"],
        link_hosts=["203.0.113.10", "203.0.113.11"],
    )
    user = (await node.client().users()).data[0]
    assert len(user.links.tls) == 4
    assert user.observed_secret_fp("b.example.com") == secret_fingerprint(SECRET_A)
    assert user.observed_secret_fp("unlisted.example.com") == secret_fingerprint(SECRET_A)


# ---------------------------------------------------------------------------
# patch (JSON Merge Patch)
# ---------------------------------------------------------------------------


async def seeded(node: FakeNode) -> None:
    await node.client().create_user(
        "alice",
        SECRET_A,
        expiration=EXPIRY,
        limits=UserLimits(
            max_tcp_conns=16,
            max_unique_ips=2,
            data_quota_bytes=1000,
            rate_limit_up_bps=10,
            rate_limit_down_bps=20,
            user_ad_tag=SECRET_C,
        ),
    )


async def test_patch_sets_and_clears_with_null(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"seed": SECRET_C})
    await seeded(node)
    client = node.client()
    changed = await client.patch_user("alice", {"max_tcp_conns": 5, "max_unique_ips": 3})
    assert (changed.data.max_tcp_conns, changed.data.max_unique_ips) == (5, 3)
    assert changed.data.data_quota_bytes == 1000  # not mentioned: unchanged
    cleared = await client.patch_user(
        "alice",
        {
            "max_tcp_conns": None,
            "max_unique_ips": None,
            "data_quota_bytes": None,
            "user_ad_tag": None,
            "rate_limit_up_bps": None,
            "rate_limit_down_bps": None,
            "expiration_rfc3339": None,
        },
    )
    user = cleared.data
    assert user.max_tcp_conns is None
    assert user.max_unique_ips is None
    assert user.data_quota_bytes is None
    assert user.user_ad_tag is None
    assert (user.rate_limit_up_bps, user.rate_limit_down_bps) == (None, None)
    assert user.expiration_rfc3339 is None
    assert user.expires_at is None
    assert user.enabled is True
    assert cleared.revision == node.state.revision
    access = node.state.persisted_snapshot()["access"]
    for table in ("user_expirations", "user_rate_limits", "user_max_tcp_conns", "user_ad_tags"):
        assert "alice" not in access[table]


async def test_patch_expiration_in_every_accepted_form(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    for value in (EXPIRY, "2026-10-17T23:59:00+03:00", datetime(2026, 10, 17, 20, 59, tzinfo=UTC)):
        await client.patch_user("alice", {"expiration_rfc3339": None})
        reply = await client.patch_user("alice", {"expiration_rfc3339": value})
        assert reply.data.expires_at == EXPIRY


async def test_patch_enabled_false_true_and_null(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    assert (await client.patch_user("alice", {"enabled": False})).data.enabled is False
    assert (await client.patch_user("alice", {"enabled": True})).data.enabled is True
    await client.patch_user("alice", {"enabled": False})
    assert (await client.patch_user("alice", {"enabled": None})).data.enabled is True


async def test_patch_secret_changes_what_the_links_say(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    before = (await client.user("alice")).data.observed_secret_fp()  # type: ignore[union-attr]
    reply = await client.patch_user("alice", {"secret": SECRET_B})
    assert before == secret_fingerprint(SECRET_A)
    assert reply.data.observed_secret_fp() == secret_fingerprint(SECRET_B)
    assert node.state.secret_of("alice") == SECRET_B


async def test_a_patch_with_the_same_secret_does_not_cut_sessions(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.state.set_active_ips("alice", ["203.0.113.5"], connections=2)
    reply = await node.client().patch_user("alice", {"secret": SECRET_A})
    assert reply.data.current_connections == 2
    assert reply.data.active_unique_ips_list == ("203.0.113.5",)
    cut = await node.client().patch_user("alice", {"secret": SECRET_B})
    assert cut.data.current_connections == 0
    assert cut.data.active_unique_ips_list == ()


async def test_an_empty_patch_and_a_noop_patch_keep_the_revision(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    before = node.state.revision
    empty = await client.patch_user("alice", {})
    noop = await client.patch_user("alice", {"enabled": True, "secret": SECRET_A})
    assert (empty.status, noop.status) == (200, 200)
    assert empty.revision == noop.revision == before
    assert node.state.config_reload_count == 0


async def test_patch_unknown_user_is_not_found(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    with pytest.raises(TelemtNotFound) as caught:
        await node.client().patch_user("nobody", {"enabled": False})
    assert caught.value.is_missing_user
    assert not is_retryable(caught.value)


# ---------------------------------------------------------------------------
# enable / disable / delete
# ---------------------------------------------------------------------------


async def test_disable_cuts_sessions_and_enable_does_not_restore_them(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    node.state.set_active_ips("alice", ["203.0.113.5", "198.51.100.7"])
    off = await client.disable_user("alice")
    assert off.data.enabled is False
    assert off.data.current_connections == 0
    assert off.data.active_unique_ips_list == ()
    on = await client.enable_user("alice")
    assert on.data.enabled is True
    assert on.data.current_connections == 0
    assert off.revision != on.revision
    assert on.revision == node.state.revision


async def test_disable_and_enable_are_idempotent(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    first = await client.disable_user("alice")
    again = await client.disable_user("alice")
    assert first.revision == again.revision
    assert (await client.enable_user("alice")).revision != again.revision
    assert (await client.enable_user("alice")).data.enabled is True


@pytest.mark.parametrize("action", ["enable_user", "disable_user"])
async def test_enable_disable_unknown_user_is_not_found(fake_node: Factory, action: str) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    with pytest.raises(TelemtNotFound) as caught:
        await getattr(node.client(), action)("nobody")
    assert caught.value.is_missing_user


async def test_delete_removes_the_user_and_is_then_idempotent(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    client = node.client()
    reply = await client.delete_user("bob")
    assert reply is not None
    assert (reply.data.username, reply.data.in_runtime, reply.status) == ("bob", True, 202)
    assert reply.revision == node.state.revision
    assert await client.user("bob") is None
    assert await client.delete_user("bob") is None
    assert [u.username for u in (await client.users()).data] == ["alice"]


async def test_delete_the_last_user_is_a_conflict(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    with pytest.raises(TelemtConflict) as caught:
        await node.client().delete_user("alice")
    assert caught.value.last_user_forbidden
    assert not is_retryable(caught.value)
    assert node.state.usernames == ["alice"]


async def test_a_deleted_user_can_be_created_again(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    client = node.client()
    await client.delete_user("bob")
    reply = await client.create_user("bob", SECRET_C)
    assert reply.data.observed_secret_fp() == secret_fingerprint(SECRET_C)


# ---------------------------------------------------------------------------
# 202: persisted, not yet in the runtime
# ---------------------------------------------------------------------------


async def test_a_lagging_node_answers_202_which_is_a_success(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, runtime_lag_seconds=3)
    client = node.client()
    created = await client.create_user("bob", SECRET_B)
    assert created.status == 202
    assert created.runtime_pending is True
    assert created.data.in_runtime is False
    assert created.data.enabled is True
    assert created.revision == node.state.revision
    patched = await client.patch_user("bob", {"max_tcp_conns": 2})
    assert (patched.status, patched.runtime_pending) == (202, True)
    assert (await client.disable_user("bob")).runtime_pending is True
    assert (await client.enable_user("bob")).runtime_pending is True
    assert (await client.user("bob")).data.in_runtime is False  # type: ignore[union-attr]
    fake_clock.advance(3)
    fresh = await client.user("bob")
    assert fresh is not None
    assert fresh.data.in_runtime is True
    assert (await client.patch_user("bob", {"max_tcp_conns": 3})).runtime_pending is False


async def test_delete_is_202_while_the_runtime_still_has_the_user(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    node = fake_node(
        "node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B}, runtime_lag_seconds=5
    )
    reply = await node.client().delete_user("bob")
    assert reply is not None
    assert (reply.status, reply.runtime_pending, reply.data.in_runtime) == (202, True, True)
    fake_clock.advance(5)
    assert node.state.runtime_usernames() == ["alice"]


async def test_a_user_that_is_not_in_the_runtime_has_no_active_ips_listed(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, runtime_lag_seconds=60)
    client = node.client()
    await client.create_user("bob", SECRET_B)
    node.state.set_active_ips("bob", ["203.0.113.5"])
    assert (await client.active_ips()).data.by_user() == {}
    fake_clock.advance(60)
    assert (await client.active_ips()).data.by_user() == {"bob": ("203.0.113.5",)}


# ---------------------------------------------------------------------------
# revisions
# ---------------------------------------------------------------------------


async def test_every_mutation_returns_a_new_revision_and_reads_return_the_latest(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    client = node.client()
    seen = [(await client.users()).revision]
    steps: list[Callable[[], Awaitable[Reply[Any] | None]]] = [
        lambda: client.create_user("carol", SECRET_C),
        lambda: client.patch_user("carol", {"max_tcp_conns": 3}),
        lambda: client.patch_user("carol", {"max_tcp_conns": 4}),
        lambda: client.patch_user("carol", {"max_tcp_conns": None}),
        lambda: client.disable_user("carol"),
        lambda: client.enable_user("carol"),
        lambda: client.patch_user("carol", {"secret": SECRET_A}),
        lambda: client.patch_user("carol", {"expiration_rfc3339": EXPIRY}),
        lambda: client.delete_user("carol"),
    ]
    for step in steps:
        reply = await step()
        assert reply is not None
        assert reply.revision == node.state.revision
        assert (await client.users()).revision == reply.revision
        seen.append(reply.revision)
    assert all(a != b for a, b in pairwise(seen))  # each change is visible
    assert node.state.config_reload_count == len(steps)
    assert node.state.mutations == len(steps)


async def test_the_revision_is_content_addressed_like_the_real_one(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    client = node.client()
    start = (await client.users()).revision
    created = await client.create_user("carol", SECRET_C)
    deleted = await client.delete_user("carol")
    assert created.revision != start
    assert deleted is not None
    assert deleted.revision == start  # the same persisted content is the same revision
    assert node.state.mutations == 2  # while the mutation counter only ever grows


async def test_reads_do_not_change_the_revision(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    revisions = {
        (await client.users()).revision,
        (await client.user("alice")).revision,  # type: ignore[union-attr]
        (await client.active_ips()).revision,
        (await client.health()).revision,
        (await client.ready()).revision,
        (await client.system_info()).revision,
        (await client.stats_summary()).revision,
        (await client.security_posture()).revision,
        (await client.config_domains()).revision,
    }
    assert revisions == {node.state.revision}


async def test_traffic_and_connections_do_not_move_the_revision(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    before = (await client.users()).revision
    node.state.add_traffic("alice", 10**6)
    node.state.set_active_ips("alice", ["203.0.113.5"])
    assert (await client.users()).revision == before


async def test_an_out_of_band_edit_moves_the_revision_the_panel_last_saw(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    mine = (await client.patch_user("alice", {"max_tcp_conns": 3})).revision
    node.state.edit_user("alice", max_tcp_conns=9)  # an admin edits the file behind our back
    theirs = (await client.users()).revision
    assert theirs != mine  # design 5.5: revision != last_own_revision triggers a full poll
    assert (await client.users()).data[0].max_tcp_conns == 9


# ---------------------------------------------------------------------------
# status endpoints
# ---------------------------------------------------------------------------


async def test_health_and_security_posture(fake_node: Factory) -> None:
    node = fake_node("node-a")
    client = node.client()
    health = await client.health()
    assert (health.data.status, health.data.read_only) == ("ok", False)
    posture = (await client.security_posture()).data
    assert posture.api_auth_header_enabled is True
    assert posture.api_read_only is False
    assert posture.telemetry_user_enabled is True
    node.state.set_read_only(True)
    assert (await client.health()).data.read_only is True
    assert (await client.security_posture()).data.api_read_only is True


async def test_a_read_only_node_refuses_mutations_as_an_auth_class_error(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A}, read_only=True)
    client = node.client(auth_header_prev="fake-auth-older")
    with pytest.raises(TelemtError) as caught:
        await client.patch_user("alice", {"enabled": False})
    assert caught.value.kind == "auth"
    assert caught.value.code == "read_only"
    assert len(node.requests) == 1  # no retry with the previous header: nothing to fix there
    assert (await client.users()).status == 200


async def test_ready_and_not_ready(fake_node: Factory) -> None:
    node = fake_node("node-a")
    client = node.client()
    ready = await client.ready()
    assert (ready.status, ready.data.ready, ready.data.reason) == (200, True, None)
    node.state.set_ready(admission_open=False)
    closed = await client.ready()
    assert (closed.status, closed.data.ready, closed.data.reason) == (
        503,
        False,
        "admission_closed",
    )
    assert closed.data.admission_open is False
    node.state.set_ready(healthy_upstreams=0)
    down = await client.ready()
    assert (down.data.ready, down.data.reason) == (False, "no_healthy_upstreams")
    assert (down.data.healthy_upstreams, down.data.total_upstreams) == (0, 1)
    assert down.revision == node.state.revision


async def test_system_info_follows_the_shared_clock(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    node = fake_node("node-a")
    client = node.client()
    started = fake_clock.now()
    fake_clock.advance(90)
    info = (await client.system_info()).data
    assert info.version == "3.5.11"
    assert info.process_started_at_epoch_secs == started
    assert info.uptime_seconds == 90.0
    assert info.node_epoch == fake_clock.now()
    assert info.clock_skew(fake_clock.now()) == 0.0
    assert info.config_reload_count == 0
    assert info.last_config_reload_epoch_secs is None
    assert info.config_hash == node.state.revision


async def test_clock_skew_is_what_the_pollers_estimate(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    node = fake_node("node-a")
    info = (await node.client().system_info()).data
    panel_clock = fake_clock.now() - 40  # the panel's clock is behind the node's by 40 s
    assert info.clock_skew(panel_clock) == 40.0


async def test_config_reload_count_grows_with_mutations_and_reports_the_time(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    for expected in (1, 2, 3):
        await client.patch_user("alice", {"max_tcp_conns": expected})
        fake_clock.advance(10)
    info = (await client.system_info()).data
    assert info.config_reload_count == 3
    assert info.last_config_reload_epoch_secs == fake_clock.now() - 10


async def test_stats_summary_counters(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    client = node.client()
    node.state.bump_summary(
        connections=100,
        bad=7,
        handshake_timeouts=3,
        bad_class="bad_secret",
        handshake_failure_class="timeout",
    )
    summary = (await client.stats_summary()).data
    assert summary.connections_total == 100
    assert summary.connections_bad_total == 7
    assert summary.handshake_timeouts_total == 3
    assert summary.configured_users == 2
    assert [(c.klass, c.total) for c in summary.connections_bad_by_class] == [("bad_secret", 7)]
    assert [(c.klass, c.total) for c in summary.handshake_failures_by_class] == [("timeout", 1)]


async def test_config_domains(fake_node: Factory) -> None:
    node = fake_node("node-a", tls_domain="a.example.com", tls_domains=["b.example.com"])
    client = node.client()
    reply = await client.config_domains()
    assert reply.data.tls_domain == "a.example.com"
    assert reply.data.tls_domains == ("b.example.com",)
    assert reply.data.all_domains == ("a.example.com", "b.example.com")
    assert reply.revision == node.state.revision
    node.state.set_tls_domains("c.example.com")
    again = await client.config_domains()
    assert again.data.all_domains == ("c.example.com",)
    assert again.revision != reply.revision


async def test_config_domains_does_not_keep_the_rest_of_the_config(fake_node: Factory) -> None:
    node = fake_node("node-a")
    node.state.set_config_section(
        "upstreams", [{"type": "socks5", "address": "10.0.0.1:1080", "password": "fake-pw-1234"}]
    )
    reply = await node.client().config_domains()
    assert "fake-pw-1234" not in repr(reply)
    assert "fake-pw-1234" not in str(reply.data.model_dump())


# ---------------------------------------------------------------------------
# active IPs
# ---------------------------------------------------------------------------


async def test_active_ips_lists_users_with_connections(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    client = node.client()
    assert (await client.active_ips()).data.by_user() == {}
    node.state.set_active_ips("bob", ["198.51.100.7", "::ffff:203.0.113.5"])
    node.state.set_active_ips("alice", ["203.0.113.5"])
    reply = await client.active_ips()
    assert reply.data.by_user() == {
        "alice": ("203.0.113.5",),
        "bob": ("198.51.100.7", "::ffff:203.0.113.5"),
    }
    assert [entry.username for entry in reply.data.users] == ["alice", "bob"]
    node.state.set_active_ips("bob", [])
    assert set((await client.active_ips()).data.by_user()) == {"alice"}


async def test_user_view_carries_connections_ips_and_traffic(fake_node: Factory) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    node.state.set_active_ips("alice", ["203.0.113.5", "198.51.100.7"], connections=5)
    node.state.add_traffic("alice", 123456)
    user = (await node.client().user("alice")).data  # type: ignore[union-attr]
    assert user.current_connections == 5
    assert user.active_unique_ips == 2
    assert user.active_unique_ips_list == ("198.51.100.7", "203.0.113.5")
    assert user.recent_unique_ips == 2
    assert user.total_octets == 123456


async def test_global_limits_show_through_as_if_they_were_per_user(fake_node: Factory) -> None:
    node = fake_node(
        "node-a",
        initial_users={"alice": SECRET_A},
        global_max_unique_ips=5,
        global_max_tcp_conns=100,
    )
    client = node.client()
    user = (await client.user("alice")).data  # type: ignore[union-attr]
    assert (user.max_unique_ips, user.max_tcp_conns) == (5, 100)  # never set for this user
    cleared = await client.patch_user("alice", {"max_unique_ips": None})
    assert cleared.data.max_unique_ips == 5


# ---------------------------------------------------------------------------
# counters that reset, and those that must not (design 6.5)
# ---------------------------------------------------------------------------


async def test_api_mutations_never_reset_total_octets_or_the_process_start(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    client = node.client()
    node.state.add_traffic("alice", 5000)
    node.state.add_traffic("bob", 7000)
    started = (await client.system_info()).data.process_started_at_epoch_secs
    await client.create_user("carol", SECRET_C)
    await client.patch_user("bob", {"max_tcp_conns": 4, "expiration_rfc3339": EXPIRY})
    await client.disable_user("alice")
    await client.enable_user("alice")
    await client.delete_user("carol")
    users = {u.username: u for u in (await client.users()).data}
    assert users["alice"].total_octets == 5000
    assert users["bob"].total_octets == 7000
    info = (await client.system_info()).data
    assert info.process_started_at_epoch_secs == started
    assert info.config_reload_count == 5


async def test_a_restart_is_visible_as_a_new_process_start_and_zeroed_counters(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    node.state.add_traffic("alice", 5000)
    node.state.set_active_ips("alice", ["203.0.113.5"])
    await client.patch_user("alice", {"max_tcp_conns": 2})
    old = (await client.system_info()).data
    fake_clock.advance(600)
    node.state.restart_process()
    new = (await client.system_info()).data
    assert new.process_started_at_epoch_secs > old.process_started_at_epoch_secs
    assert new.process_started_at_epoch_secs == fake_clock.now()
    assert new.uptime_seconds == 0.0
    assert new.config_reload_count == 0
    user = (await client.user("alice")).data  # type: ignore[union-attr]
    assert user.total_octets == 0
    assert user.current_connections == 0
    assert user.active_unique_ips_list == ()
    assert user.max_tcp_conns == 2  # the config on disk survived


async def test_a_generation_reload_zeroes_the_octets_but_not_the_process_start(
    fake_node: Factory,
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A})
    client = node.client()
    node.state.add_traffic("alice", 5000)
    started = (await client.system_info()).data.process_started_at_epoch_secs
    node.state.generation_reload()
    assert (await client.user("alice")).data.total_octets == 0  # type: ignore[union-attr]
    assert (await client.system_info()).data.process_started_at_epoch_secs == started


async def test_idle_eviction_zeroes_a_counter_after_24_hours(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    node = fake_node("node-a", initial_users={"alice": SECRET_A, "bob": SECRET_B})
    client = node.client()
    node.state.add_traffic("alice", 5000)
    node.state.add_traffic("bob", 6000)
    fake_clock.advance(86400)
    node.state.add_traffic("bob", 1)
    assert (await client.user("alice")).data.total_octets == 5000  # type: ignore[union-attr]
    fake_clock.advance(1)
    users = {u.username: u.total_octets for u in (await client.users()).data}
    assert users == {"alice": 0, "bob": 6001}


async def test_the_uptime_never_goes_backwards_across_polls(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    node = fake_node("node-a")
    client = node.client()
    values = []
    for _ in range(5):
        fake_clock.advance(60)
        values.append((await client.system_info()).data.uptime_seconds)
    assert values == [60.0, 120.0, 180.0, 240.0, 300.0]


# ---------------------------------------------------------------------------
# a fleet
# ---------------------------------------------------------------------------


async def test_several_nodes_share_a_clock_and_nothing_else(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    first = fake_node("node-a", initial_users={"alice": SECRET_A}, tls_domain="a.example.com")
    second = fake_node("node-b", initial_users={"alice": SECRET_B}, tls_domain="b.example.com")
    one, two = first.client(), second.client()
    await one.create_user("carol", SECRET_C, expiration=EXPIRY)
    assert [u.username for u in (await one.users()).data] == ["alice", "carol"]
    assert [u.username for u in (await two.users()).data] == ["alice"]
    assert (await one.user("alice")).data.observed_secret_fp() == secret_fingerprint(SECRET_A)  # type: ignore[union-attr]
    assert (await two.user("alice")).data.observed_secret_fp() == secret_fingerprint(SECRET_B)  # type: ignore[union-attr]
    assert (await two.config_domains()).data.all_domains == ("b.example.com",)
    assert (await one.system_info()).data.config_reload_count == 1
    assert (await two.system_info()).data.config_reload_count == 0
    fake_clock.advance(300)
    assert (await one.system_info()).data.uptime_seconds == 300.0
    assert (await two.system_info()).data.uptime_seconds == 300.0
    first.state.restart_process()
    assert (await one.system_info()).data.uptime_seconds == 0.0
    assert (await two.system_info()).data.uptime_seconds == 300.0


async def test_one_dead_node_does_not_affect_the_others(fake_node: Factory) -> None:
    first = fake_node("node-a", initial_users={"alice": SECRET_A})
    second = fake_node("node-b", initial_users={"alice": SECRET_A})
    first.failures.down()
    with pytest.raises(TelemtError) as caught:
        await first.client().users()
    assert caught.value.kind == "transport"
    assert len((await second.client().users()).data) == 1


async def test_each_node_has_its_own_credentials(fake_node: Factory) -> None:
    first = fake_node("node-a", initial_users={"alice": SECRET_A})
    second = fake_node("node-b", initial_users={"alice": SECRET_A})
    assert first.auth_header != second.auth_header
    wrong = first.client(auth_header=second.auth_header)
    with pytest.raises(TelemtError) as caught:
        await wrong.users()
    assert caught.value.kind == "auth"


def test_the_expiry_helper_used_by_the_tests_is_the_one_the_panel_uses() -> None:
    assert to_telemt_rfc3339(EXPIRY) == "2026-10-17T20:59:00Z"
