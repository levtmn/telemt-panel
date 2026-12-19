"""The fake telemt's state machine: revision, counters, process lifecycle, runtime lag and the
control API tests drive. Direct calls on ``FakeTelemtState`` (the HTTP face is pinned in
``test_fake_api.py``).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest

from mtpanel.timeutil import FakeClock
from tests.integration.fake_telemt import SECRET_A, SECRET_B, SECRET_C
from tests.integration.fake_telemt.node import FakeNode
from tests.integration.fake_telemt.state import (
    IDLE_TTL_SECONDS,
    RECENT_WINDOW_SECONDS,
    FakeApiError,
    FakeTelemtState,
)

Factory = Callable[..., FakeNode]


def make_state(fake_node: Factory, **kw: object) -> FakeTelemtState:
    kw.setdefault("initial_users", {"alice": SECRET_A, "bob": SECRET_B})
    return fake_node("node-a", **kw).state


def view(state: FakeTelemtState, name: str = "alice") -> dict[str, Any]:
    return state.get_user(name)


# ---------------------------------------------------------------------------
# revision and reload count
# ---------------------------------------------------------------------------


def test_revision_is_a_sha256_hex_digest(fake_node: Factory) -> None:
    state = make_state(fake_node)
    assert re.fullmatch(r"[0-9a-f]{64}", state.revision)


def test_revision_is_a_function_of_the_persisted_content_only(fake_node: Factory) -> None:
    first = make_state(fake_node)
    second = fake_node("node-b", initial_users={"bob": SECRET_B, "alice": SECRET_A}).state
    assert first.revision == second.revision  # same content, whatever the node and the order
    first.create_user({"username": "carol", "secret": SECRET_C})
    assert first.revision != second.revision
    second.create_user({"username": "carol", "secret": SECRET_C})
    assert first.revision == second.revision


@pytest.mark.parametrize(
    "mutation",
    [
        lambda s: s.create_user({"username": "carol"}),
        lambda s: s.patch_user("alice", {"max_tcp_conns": 3}),
        lambda s: s.patch_user("alice", {"enabled": False}),
        lambda s: s.patch_user("alice", {"secret": SECRET_C}),
        lambda s: s.patch_user("alice", {"expiration_rfc3339": "2030-01-01T00:00:00Z"}),
        lambda s: s.set_enabled("alice", False),
        lambda s: s.delete_user("bob"),
        lambda s: s.set_tls_domains("other.example.com"),
        lambda s: s.set_config_section("web", {"enabled": True}),
        lambda s: s.add_user("carol", SECRET_C),
        lambda s: s.edit_user("alice", max_unique_ips=2),
        lambda s: s.remove_user("bob"),
    ],
)
def test_every_persisted_change_moves_the_revision_and_counts_one_reload(
    fake_node: Factory, mutation: Callable[[FakeTelemtState], object]
) -> None:
    state = make_state(fake_node)
    before = state.revision
    mutation(state)
    assert state.revision != before
    assert state.config_reload_count == 1


@pytest.mark.parametrize(
    "noop",
    [
        lambda s: s.patch_user("alice", {}),
        lambda s: s.patch_user("alice", {"enabled": True}),
        lambda s: s.patch_user("alice", {"secret": SECRET_A}),
        lambda s: s.patch_user("alice", {"max_tcp_conns": None}),
        lambda s: s.set_enabled("alice", True),
        lambda s: s.set_tls_domains("tls.example.com"),
        lambda s: s.add_traffic("alice", 100),
        lambda s: s.set_active_ips("alice", ["203.0.113.5"]),
        lambda s: s.set_connections("alice", 4),
    ],
)
def test_changes_that_persist_nothing_keep_the_revision_and_the_reload_count(
    fake_node: Factory, noop: Callable[[FakeTelemtState], object]
) -> None:
    state = make_state(fake_node)
    before = state.revision
    noop(state)
    assert state.revision == before
    assert state.config_reload_count == 0
    assert state.last_config_reload is None


def test_failed_requests_change_nothing(fake_node: Factory) -> None:
    state = make_state(fake_node)
    before = state.revision
    calls: tuple[Callable[[], object], ...] = (
        lambda: state.create_user({"username": "alice"}),
        lambda: state.create_user({"username": "bad name"}),
        lambda: state.patch_user("nobody", {}),
        lambda: state.patch_user("alice", {"secret": "bad"}),
        lambda: state.delete_user("nobody"),
        lambda: state.set_enabled("nobody", False),
    )
    for call in calls:
        with pytest.raises(FakeApiError):
            call()
    assert state.revision == before
    assert state.config_reload_count == 0


def test_reload_count_grows_with_each_change_and_remembers_the_time(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    state = make_state(fake_node)
    state.create_user({"username": "c1"})
    first = fake_clock.now()
    fake_clock.advance(30)
    state.create_user({"username": "c2"})
    assert state.config_reload_count == 2
    assert state.last_config_reload == first + 30
    assert state.system_info()["last_config_reload_epoch_secs"] == first + 30


def test_api_mutations_never_reset_a_single_counter(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    state.add_traffic("bob", 2000)
    state.set_active_ips("alice", ["203.0.113.5", "198.51.100.7"])
    state.set_connections("bob", 3)
    state.bump_summary(connections=10, bad=2, handshake_timeouts=1)
    started = state.process_started_at

    state.create_user({"username": "carol"})
    state.patch_user("alice", {"max_tcp_conns": 5, "expiration_rfc3339": "2030-01-01T00:00:00Z"})
    state.set_enabled("bob", True)
    state.patch_user("bob", {"enabled": True})
    state.delete_user("carol")

    assert state.config_reload_count == 3
    assert state.process_started_at == started
    alice, bob = view(state, "alice"), view(state, "bob")
    assert alice["total_octets"] == 1000
    assert bob["total_octets"] == 2000
    assert alice["active_unique_ips_list"] == ["198.51.100.7", "203.0.113.5"]
    assert alice["current_connections"] == 2
    assert bob["current_connections"] == 3
    assert state.stats_summary()["connections_total"] == 10
    assert state.stats_summary()["connections_bad_total"] == 2
    assert state.stats_summary()["handshake_timeouts_total"] == 1


def test_the_persisted_snapshot_uses_the_stored_expiration_format(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.create_user(
        {
            "username": "carol",
            "secret": SECRET_C,
            "expiration_rfc3339": "2026-12-31T23:59:00+03:00",
            "max_tcp_conns": 3,
            "max_unique_ips": 2,
            "data_quota_bytes": 9,
            "user_ad_tag": SECRET_A,
            "rate_limit_down_bps": 7,
            "enabled": False,
        }
    )
    access = state.persisted_snapshot()["access"]
    assert access["users"]["carol"] == SECRET_C
    assert access["user_expirations"] == {"carol": "2026-12-31T20:59:00Z"}
    assert access["user_max_tcp_conns"] == {"carol": 3}
    assert access["user_max_unique_ips"] == {"carol": 2}
    assert access["user_data_quota"] == {"carol": 9}
    assert access["user_ad_tags"] == {"carol": SECRET_A}
    assert access["user_rate_limits"] == {"carol": {"up_bps": 0, "down_bps": 7}}
    assert access["user_enabled"] == {"carol": False}
    assert set(access["users"]) == {"alice", "bob", "carol"}
    assert state.persisted_snapshot()["censorship"] == {
        "tls_domain": "tls.example.com",
        "tls_domains": [],
    }


# ---------------------------------------------------------------------------
# process lifecycle
# ---------------------------------------------------------------------------


def test_process_start_and_uptime_follow_the_injected_clock(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    state = make_state(fake_node)
    assert state.process_started_at == fake_clock.now()
    assert state.system_info()["uptime_seconds"] == 0.0
    fake_clock.advance(125)
    info = state.system_info()
    assert info["uptime_seconds"] == 125.0
    assert info["process_started_at_epoch_secs"] == state.process_started_at
    assert state.stats_summary()["uptime_seconds"] == 125.0
    assert isinstance(info["uptime_seconds"], float)


def test_a_clock_that_moves_backwards_cannot_give_a_negative_uptime(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    state = make_state(fake_node)
    fake_clock.advance(-50)
    assert state.system_info()["uptime_seconds"] == 0.0


def test_nodes_created_later_start_at_the_clock_of_that_moment(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    first = make_state(fake_node)
    fake_clock.advance(3600)
    second = fake_node("node-b").state
    assert second.process_started_at == first.process_started_at + 3600
    fake_clock.advance(10)
    assert first.system_info()["uptime_seconds"] == 3610.0
    assert second.system_info()["uptime_seconds"] == 10.0


def test_restart_gives_a_new_start_time_even_if_the_clock_did_not_move(fake_node: Factory) -> None:
    state = make_state(fake_node)
    old = state.process_started_at
    state.restart_process()
    assert state.process_started_at == old + 1
    assert state.uptime_seconds() == 0.0  # saturates, like Rust's saturating_sub
    state.restart_process()
    assert state.process_started_at == old + 2


def test_restart_uses_the_clock_when_it_is_ahead(fake_node: Factory, fake_clock: FakeClock) -> None:
    state = make_state(fake_node)
    fake_clock.advance(500)
    state.restart_process()
    assert state.process_started_at == fake_clock.now()
    fake_clock.advance(20)
    assert state.uptime_seconds() == 20.0


def test_restart_zeroes_the_counters_and_forgets_the_ip_tracker(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    state.set_active_ips("alice", ["203.0.113.5"], connections=2)
    state.bump_summary(
        connections=5, bad=1, handshake_timeouts=1, bad_class="x", handshake_failure_class="y"
    )
    state.create_user({"username": "carol"})
    assert state.config_reload_count == 1
    state.restart_process()
    alice = view(state)
    assert alice["total_octets"] == 0
    assert alice["current_connections"] == 0
    assert alice["active_unique_ips_list"] == []
    assert alice["recent_unique_ips_list"] == []
    summary = state.stats_summary()
    assert summary["connections_total"] == 0
    assert summary["connections_bad_total"] == 0
    assert summary["handshake_timeouts_total"] == 0
    assert summary["connections_bad_by_class"] == []
    assert summary["handshake_failures_by_class"] == []
    assert state.config_reload_count == 0
    assert state.last_config_reload is None
    assert "last_config_reload_epoch_secs" not in state.system_info()


def test_restart_keeps_the_config_and_admits_every_user_at_once(fake_node: Factory) -> None:
    state = make_state(fake_node, runtime_lag_seconds=60)
    state.create_user({"username": "carol", "secret": SECRET_C})
    assert view(state, "carol")["in_runtime"] is False
    revision = state.revision
    state.restart_process()
    assert state.revision == revision
    assert state.usernames == ["alice", "bob", "carol"]
    assert view(state, "carol")["in_runtime"] is True


def test_restart_drops_users_that_were_only_lingering_in_the_runtime(fake_node: Factory) -> None:
    state = make_state(fake_node, runtime_lag_seconds=60)
    state.delete_user("bob")
    assert state.runtime_usernames() == ["alice", "bob"]
    state.restart_process()
    assert state.runtime_usernames() == ["alice"]


def test_generation_reload_rebuilds_stats_but_keeps_process_ip_tracker_and_connections(
    fake_node: Factory,
) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    state.set_active_ips("alice", ["203.0.113.5"], connections=2)
    state.bump_summary(connections=7)
    started = state.process_started_at
    state.generation_reload()
    alice = view(state)
    assert alice["total_octets"] == 0
    assert alice["active_unique_ips_list"] == ["203.0.113.5"]
    assert alice["current_connections"] == 2
    assert state.process_started_at == started
    assert state.config_reload_count == 1
    assert state.stats_summary()["connections_total"] == 7


# ---------------------------------------------------------------------------
# idle eviction of the traffic counter
# ---------------------------------------------------------------------------


def test_ttl_is_24_hours() -> None:
    assert IDLE_TTL_SECONDS == 86400


def test_a_counter_survives_exactly_24_hours_of_idleness(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    fake_clock.advance(IDLE_TTL_SECONDS)
    assert view(state)["total_octets"] == 1000
    fake_clock.advance(1)
    assert view(state)["total_octets"] == 0


def test_traffic_after_an_eviction_counts_from_zero(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    fake_clock.advance(IDLE_TTL_SECONDS + 1)
    assert view(state)["total_octets"] == 0
    state.add_traffic("alice", 5)
    assert view(state)["total_octets"] == 5


def test_activity_restarts_the_idle_clock(fake_node: Factory, fake_clock: FakeClock) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    fake_clock.advance(IDLE_TTL_SECONDS - 10)
    state.add_traffic("alice", 1)  # still active
    fake_clock.advance(IDLE_TTL_SECONDS - 10)
    assert view(state)["total_octets"] == 1001
    fake_clock.advance(11)
    assert view(state)["total_octets"] == 0


def test_connection_activity_also_restarts_the_idle_clock(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    fake_clock.advance(IDLE_TTL_SECONDS - 5)
    state.set_active_ips("alice", [])
    fake_clock.advance(IDLE_TTL_SECONDS - 5)
    assert view(state)["total_octets"] == 1000


def test_a_user_with_live_connections_is_never_evicted(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    state.set_connections("alice", 1)
    fake_clock.advance(IDLE_TTL_SECONDS * 5)
    assert view(state)["total_octets"] == 1000
    state.set_connections("alice", 0)  # activity: the idle clock starts now
    assert view(state)["total_octets"] == 1000
    fake_clock.advance(IDLE_TTL_SECONDS + 1)
    assert view(state)["total_octets"] == 0


def test_eviction_is_per_user(fake_node: Factory, fake_clock: FakeClock) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    fake_clock.advance(IDLE_TTL_SECONDS)
    state.add_traffic("bob", 2000)
    fake_clock.advance(1)
    assert view(state, "alice")["total_octets"] == 0
    assert view(state, "bob")["total_octets"] == 2000


def test_eviction_can_be_switched_off(fake_node: Factory, fake_clock: FakeClock) -> None:
    state = make_state(fake_node, idle_eviction=False)
    state.add_traffic("alice", 1000)
    fake_clock.advance(IDLE_TTL_SECONDS * 3)
    assert view(state)["total_octets"] == 1000


def test_idle_reset_zeroes_one_user_or_all(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    state.add_traffic("bob", 2000)
    state.idle_reset("alice")
    assert view(state, "alice")["total_octets"] == 0
    assert view(state, "bob")["total_octets"] == 2000
    state.idle_reset()
    assert view(state, "bob")["total_octets"] == 0


def test_idle_reset_refuses_a_user_with_live_connections(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.add_traffic("alice", 1000)
    state.set_connections("alice", 1)
    with pytest.raises(ValueError, match="live connections"):
        state.idle_reset("alice")
    with pytest.raises(ValueError, match="live connections"):
        state.idle_reset()
    assert view(state)["total_octets"] == 1000


def test_telemetry_off_counts_nothing_but_the_octets_are_kept_for_later(fake_node: Factory) -> None:
    state = make_state(fake_node, telemetry_user_enabled=False)
    state.add_traffic("alice", 1000)
    assert view(state)["total_octets"] == 0
    assert state.security_posture()["telemetry_user_enabled"] is False
    state.telemetry_user_enabled = True
    assert view(state)["total_octets"] == 1000


# ---------------------------------------------------------------------------
# IPs and connections
# ---------------------------------------------------------------------------


def test_set_active_ips_defaults_to_one_connection_per_ip(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.set_active_ips("alice", ["203.0.113.5", "198.51.100.7"])
    alice = view(state)
    assert alice["current_connections"] == 2
    assert alice["active_unique_ips"] == 2
    state.set_active_ips("alice", ["203.0.113.5"], connections=9)
    assert view(state)["current_connections"] == 9
    state.set_active_ips("alice", [])
    assert view(state)["current_connections"] == 0
    assert view(state)["active_unique_ips"] == 0


def test_active_ips_are_sorted_ipv4_before_ipv6_numerically(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.set_active_ips("alice", ["2001:db8::2", "10.0.0.10", "10.0.0.9", "::1", "2001:db8::1"])
    assert view(state)["active_unique_ips_list"] == [
        "10.0.0.9",
        "10.0.0.10",
        "::1",
        "2001:db8::1",
        "2001:db8::2",
    ]


def test_ips_are_validated_and_kept_in_the_form_they_were_given(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.set_active_ips("alice", ["::ffff:203.0.113.5", "2001:db8::1"])
    assert view(state)["active_unique_ips_list"] == ["::ffff:203.0.113.5", "2001:db8::1"]
    for bad in ("not-an-ip", "1.2.3", "", "1.2.3.4/32", "999.1.1.1"):
        with pytest.raises(ValueError, match="does not appear to be"):
            state.set_active_ips("alice", [bad])
    assert "::ffff:203.0.113.5" in view(state)["active_unique_ips_list"]  # unchanged by the failure


def test_two_spellings_of_one_ip_are_one_entry(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.set_active_ips("alice", ["2001:db8::1", "2001:0db8:0:0:0:0:0:1"])
    assert view(state)["active_unique_ips"] == 1


def test_recent_ips_stay_for_the_window_after_admission(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    assert RECENT_WINDOW_SECONDS == 30
    state = make_state(fake_node)
    state.set_active_ips("alice", ["203.0.113.5"])
    fake_clock.advance(RECENT_WINDOW_SECONDS)
    assert view(state)["recent_unique_ips_list"] == ["203.0.113.5"]
    assert view(state)["recent_unique_ips"] == 1
    fake_clock.advance(1)
    assert view(state)["recent_unique_ips_list"] == []
    assert view(state)["active_unique_ips_list"] == ["203.0.113.5"]  # still connected


def test_an_ip_that_left_stays_recent_until_the_window_ends(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    state = make_state(fake_node)
    state.set_active_ips("alice", ["203.0.113.5"])
    fake_clock.advance(10)
    state.set_active_ips("alice", [])
    assert view(state)["active_unique_ips_list"] == []
    assert view(state)["recent_unique_ips_list"] == ["203.0.113.5"]
    fake_clock.advance(21)
    assert view(state)["recent_unique_ips_list"] == []


def test_only_new_ips_count_as_admissions(fake_node: Factory, fake_clock: FakeClock) -> None:
    state = make_state(fake_node)
    state.set_active_ips("alice", ["203.0.113.5"])
    fake_clock.advance(25)
    state.set_active_ips("alice", ["203.0.113.5", "198.51.100.7"])  # 203.0.113.5 is not re-admitted
    fake_clock.advance(10)
    assert view(state)["recent_unique_ips_list"] == ["198.51.100.7"]


def test_connection_controls_validate_their_input(fake_node: Factory) -> None:
    state = make_state(fake_node)
    with pytest.raises(ValueError, match="connections"):
        state.set_connections("alice", -1)
    with pytest.raises(ValueError, match="octets"):
        state.add_traffic("alice", -1)
    for call in (
        lambda: state.set_connections("nobody", 1),
        lambda: state.add_traffic("nobody", 1),
        lambda: state.set_active_ips("nobody", []),
        lambda: state.secret_of("nobody"),
        lambda: state.idle_reset("nobody"),
    ):
        with pytest.raises(KeyError, match="nobody"):
            call()
    state.add_traffic("alice", 0)
    state.set_connections("alice", 0)


def test_active_ips_listing_covers_runtime_users_only(fake_node: Factory) -> None:
    state = make_state(fake_node, runtime_lag_seconds=60)
    state.create_user({"username": "carol", "secret": SECRET_C})
    state.set_active_ips("carol", ["203.0.113.5"])
    state.set_active_ips("alice", ["198.51.100.7"])
    assert [entry["username"] for entry in state.active_ips()] == ["alice"]
    state.clock.advance(60)
    assert [entry["username"] for entry in state.active_ips()] == ["alice", "carol"]


# ---------------------------------------------------------------------------
# sessions (stage_user_credential)
# ---------------------------------------------------------------------------


def connected(state: FakeTelemtState) -> None:
    state.set_active_ips("alice", ["203.0.113.5", "198.51.100.7"], connections=3)


def assert_cancelled(state: FakeTelemtState) -> None:
    alice = view(state)
    assert alice["current_connections"] == 0
    assert alice["active_unique_ips_list"] == []


def assert_alive(state: FakeTelemtState) -> None:
    alice = view(state)
    assert alice["current_connections"] == 3
    assert alice["active_unique_ips"] == 2


def test_disable_cancels_the_users_sessions(fake_node: Factory) -> None:
    state = make_state(fake_node)
    connected(state)
    state.set_enabled("alice", False)
    assert_cancelled(state)


def test_patch_enabled_false_cancels_the_sessions(fake_node: Factory) -> None:
    state = make_state(fake_node)
    connected(state)
    state.patch_user("alice", {"enabled": False})
    assert_cancelled(state)


def test_a_changed_secret_cancels_the_sessions_and_forgets_the_recent_ips(
    fake_node: Factory,
) -> None:
    state = make_state(fake_node)
    connected(state)
    state.patch_user("alice", {"secret": SECRET_C})
    assert_cancelled(state)
    assert view(state)["recent_unique_ips_list"] == []


def test_a_patch_with_the_same_secret_does_not_touch_sessions(fake_node: Factory) -> None:
    state = make_state(fake_node)
    connected(state)
    state.patch_user("alice", {"secret": SECRET_A})
    assert_alive(state)


def test_the_same_secret_in_the_other_case_is_no_credential_change(fake_node: Factory) -> None:
    """``stage_user_credential`` compares the decoded credential (sha256 of the bytes): spelling
    the secret in upper case rewrites the stored text and the links, but cuts nobody."""
    state = make_state(fake_node)
    connected(state)
    state.patch_user("alice", {"secret": SECRET_A.upper()})
    assert_alive(state)
    assert state.secret_of("alice") == SECRET_A.upper()
    assert SECRET_A.upper() in view(state)["links"]["tls"][0]
    state.patch_user("alice", {"secret": SECRET_A})  # and back
    assert_alive(state)


@pytest.mark.parametrize(
    "patch",
    [
        {"max_tcp_conns": 3},
        {"expiration_rfc3339": "2030-01-01T00:00:00Z"},
        {"data_quota_bytes": 5},
        {"enabled": True},
        {"enabled": None},
        {"secret": None},
        {"user_ad_tag": None},
    ],
)
def test_other_patches_leave_sessions_alone(fake_node: Factory, patch: dict[str, object]) -> None:
    state = make_state(fake_node)
    connected(state)
    state.patch_user("alice", patch)
    assert_alive(state)


def test_enable_does_not_touch_sessions_and_disable_of_another_user_neither(
    fake_node: Factory,
) -> None:
    state = make_state(fake_node)
    connected(state)
    state.set_enabled("alice", True)
    state.set_enabled("bob", False)
    assert_alive(state)


def test_delete_cancels_sessions_and_clears_the_ip_state(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.set_active_ips("bob", ["203.0.113.5"])
    state.delete_user("bob")
    state.create_user({"username": "bob", "secret": SECRET_C})
    bob = view(state, "bob")
    assert bob["current_connections"] == 0
    assert bob["recent_unique_ips_list"] == []
    assert bob["total_octets"] == 0


# ---------------------------------------------------------------------------
# out-of-band edits
# ---------------------------------------------------------------------------


def test_out_of_band_edits_change_the_config_like_the_api_does(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.add_user("carol", SECRET_C, expiration_rfc3339="2030-01-01T00:00:00Z", enabled=False)
    carol = view(state, "carol")
    assert carol["enabled"] is False
    assert carol["expiration_rfc3339"] == "2030-01-01T00:00:00+00:00"
    state.edit_user("carol", enabled=True, expiration_rfc3339=None, max_unique_ips=3)
    carol = view(state, "carol")
    assert (carol["enabled"], carol["expiration_rfc3339"], carol["max_unique_ips"]) == (
        True,
        None,
        3,
    )
    assert state.config_reload_count == 2


def test_an_admin_may_remove_the_last_user_even_though_the_api_may_not(fake_node: Factory) -> None:
    state = make_state(fake_node, initial_users={"alice": SECRET_A})
    with pytest.raises(FakeApiError) as caught:
        state.delete_user("alice")
    assert caught.value.code == "last_user_forbidden"
    state.remove_user("alice")
    assert state.usernames == []


def test_out_of_band_add_validates_the_name_and_secret(fake_node: Factory) -> None:
    state = make_state(fake_node)
    with pytest.raises(ValueError, match="invalid user name or secret"):
        state.add_user("bad name", SECRET_C)
    with pytest.raises(ValueError, match="invalid user name or secret"):
        state.add_user("carol", "short")


def test_out_of_band_removal_of_an_unknown_user_is_a_key_error(fake_node: Factory) -> None:
    state = make_state(fake_node)
    with pytest.raises(KeyError, match="nobody"):
        state.remove_user("nobody")


def test_an_out_of_band_removal_lingers_in_the_runtime_for_the_lag(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    state = make_state(fake_node, runtime_lag_seconds=5)
    state.set_active_ips("bob", ["203.0.113.9"])
    state.remove_user("bob")
    assert state.usernames == ["alice"]  # gone from the config at once ...
    assert state.runtime_usernames() == ["alice", "bob"]  # ... but the process still serves it
    assert state.active_ips() == []  # its sessions were cancelled by the removal
    fake_clock.advance(4)
    assert state.runtime_usernames() == ["alice", "bob"]
    fake_clock.advance(1)
    assert state.runtime_usernames() == ["alice"]


def test_an_out_of_band_removal_without_lag_leaves_no_trace_in_the_runtime(
    fake_node: Factory,
) -> None:
    state = make_state(fake_node)
    state.remove_user("bob")
    assert state.runtime_usernames() == ["alice"]


# ---------------------------------------------------------------------------
# runtime lag
# ---------------------------------------------------------------------------


def test_runtime_users_follow_the_lag(fake_node: Factory, fake_clock: FakeClock) -> None:
    state = make_state(fake_node, runtime_lag_seconds=5)
    state.create_user({"username": "carol", "secret": SECRET_C})
    assert state.runtime_usernames() == ["alice", "bob"]
    assert state.stats_summary()["configured_users"] == 2
    fake_clock.advance(4)
    assert state.runtime_usernames() == ["alice", "bob"]
    fake_clock.advance(1)
    assert state.runtime_usernames() == ["alice", "bob", "carol"]
    assert state.stats_summary()["configured_users"] == 3


def test_a_recreated_user_is_not_a_zombie_any_more(fake_node: Factory) -> None:
    state = make_state(fake_node, runtime_lag_seconds=5)
    state.delete_user("bob")
    assert view(state, "alice")["in_runtime"] is True
    state.create_user({"username": "bob", "secret": SECRET_C})
    assert state.runtime_usernames() == ["alice", "bob"]
    state.clock.advance(5)
    assert state.runtime_usernames() == ["alice", "bob"]
    assert view(state, "bob")["in_runtime"] is True


def test_negative_lag_is_refused(fake_node: Factory) -> None:
    state = make_state(fake_node)
    with pytest.raises(ValueError, match="lag"):
        state.set_runtime_lag(-1)


# ---------------------------------------------------------------------------
# summary counters, defaults, fleets
# ---------------------------------------------------------------------------


def test_summary_counters_and_classes_accumulate(fake_node: Factory) -> None:
    state = make_state(fake_node)
    state.bump_summary(connections=3, bad=2, handshake_timeouts=1, bad_class="tls")
    state.bump_summary(connections=1, bad=1, bad_class="tls", handshake_failure_class="secret")
    state.bump_summary(bad_class="other")
    summary = state.stats_summary()
    assert summary["connections_total"] == 4
    assert summary["connections_bad_total"] == 3
    assert summary["handshake_timeouts_total"] == 1
    assert summary["connections_bad_by_class"] == [
        {"class": "other", "total": 1},
        {"class": "tls", "total": 3},
    ]
    assert summary["handshake_failures_by_class"] == [{"class": "secret", "total": 1}]


def test_a_node_starts_empty_unless_told_otherwise(fake_node: Factory) -> None:
    assert fake_node("node-z").state.usernames == []
    assert fake_node("node-y", initial_users={"b": SECRET_B, "a": SECRET_A}).state.usernames == [
        "a",
        "b",
    ]


def test_ready_requires_open_admission_and_a_healthy_upstream(fake_node: Factory) -> None:
    state = make_state(fake_node)
    assert state.ready()[0] == 200
    state.set_ready(admission_open=False, healthy_upstreams=0)
    status, data = state.ready()
    assert status == 503
    assert data["reason"] == "admission_closed"  # the first failing gate is reported
    state.set_ready(admission_open=True, healthy_upstreams=0)
    assert state.ready()[1]["reason"] == "no_healthy_upstreams"


def test_a_fleet_shares_one_clock_but_nothing_else(
    fake_node: Factory, fake_clock: FakeClock
) -> None:
    first = fake_node("node-a", initial_users={"alice": SECRET_A})
    second = fake_node("node-b", initial_users={"alice": SECRET_B}, tls_domain="other.example.com")
    assert first.state.clock is second.state.clock is fake_clock
    first.state.add_traffic("alice", 100)
    first.state.create_user({"username": "carol"})
    assert second.state.usernames == ["alice"]
    assert second.state.get_user("alice")["total_octets"] == 0
    assert second.state.config_reload_count == 0
    assert first.state.revision != second.state.revision
    assert first.base_url != second.base_url
    assert first.auth_header != second.auth_header
    fake_clock.advance(60)
    assert first.state.uptime_seconds() == second.state.uptime_seconds() == 60.0
    first.state.restart_process()
    assert first.state.process_started_at == second.state.process_started_at + 60
    assert second.state.uptime_seconds() == 60.0


def test_nodes_can_use_their_own_clock(fake_node: Factory, fake_clock: FakeClock) -> None:
    other = FakeClock(fake_clock.now() + 1000)
    first = fake_node("node-a")
    second = fake_node("node-b", clock=other)
    assert second.state.process_started_at == first.state.process_started_at + 1000
    other.advance(5)
    assert first.state.uptime_seconds() == 0.0
    assert second.state.uptime_seconds() == 5.0


# ---------------------------------------------------------------------------
# bulk loading (big fleets)
# ---------------------------------------------------------------------------


def test_bulk_load_adds_many_users_as_one_reload(fake_node: Factory) -> None:
    state = fake_node("node-a").state
    state.bulk_load(
        {
            "a": {"secret": SECRET_A},
            "b": {
                "secret": SECRET_B,
                "enabled": False,
                "expiration_rfc3339": "2030-01-01T00:00:00Z",
            },
            "c": {"secret": SECRET_C, "max_unique_ips": 2},
        }
    )
    assert state.usernames == ["a", "b", "c"]
    assert state.config_reload_count == 1
    assert state.mutations == 1
    assert view(state, "b")["enabled"] is False
    assert view(state, "b")["expiration_rfc3339"] == "2030-01-01T00:00:00+00:00"
    assert view(state, "c")["max_unique_ips"] == 2


def test_bulk_load_gives_the_revision_that_creating_one_by_one_gives(fake_node: Factory) -> None:
    bulk = fake_node("node-a").state
    single = fake_node("node-b").state
    users: dict[str, dict[str, Any]] = {
        "a": {"secret": SECRET_A},
        "b": {"secret": SECRET_B, "max_tcp_conns": 3},
    }
    bulk.bulk_load(users)
    for name, fields in users.items():
        single.create_user({"username": name, **fields})
    assert bulk.revision == single.revision
    assert (bulk.config_reload_count, single.config_reload_count) == (1, 2)


def test_bulk_load_of_nothing_changes_nothing(fake_node: Factory) -> None:
    state = make_state(fake_node)
    before = state.revision
    state.bulk_load({})
    assert state.revision == before
    assert state.config_reload_count == 0


def test_bulk_load_reports_the_first_bad_entry_like_the_api(fake_node: Factory) -> None:
    state = make_state(fake_node)
    with pytest.raises(FakeApiError) as caught:
        state.bulk_load({"fresh": {"secret": SECRET_C}, "alice": {"secret": SECRET_C}})
    assert caught.value.code == "user_exists"
