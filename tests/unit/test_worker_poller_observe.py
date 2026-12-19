"""Pure helpers of the node pollers (``worker/observe.py``): table-driven, boundary-exact."""

from __future__ import annotations

import json
import re

import httpx
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.classify import DiscrepancyClass
from mtpanel.domain.desired import NULL_LIMITS, NULL_LIMITS_HASH, Limits, limits_hash
from mtpanel.telemt import (
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    TelemtServerError,
    TelemtTransportError,
    UserInfo,
)
from mtpanel.timeutil import to_telemt_rfc3339
from mtpanel.worker import observe as ob
from mtpanel.worker.clients import NodeCredentialError

SECRET = "00112233445566778899aabbccddeeff"
SECRET_2 = "ffeeddccbbaa99887766554433221100"
PROP = settings(max_examples=100, deadline=None, derandomize=True)
TOKEN_RE = re.compile(
    r"timeout|transport|auth|read_only|credential|bad_response|internal|http_[1-5][0-9][0-9]"
)


def link(secret: str, domain: str = "tls.example.com") -> str:
    return f"tg://proxy?server=203.0.113.10&port=443&secret=ee{secret}{domain.encode().hex()}"


def info(username: str = "alice", **fields: object) -> UserInfo:
    base: dict[str, object] = {
        "username": username,
        "enabled": True,
        "in_runtime": True,
        "current_connections": 0,
        "active_unique_ips": 0,
        "active_unique_ips_list": [],
        "total_octets": 0,
    }
    base.update(fields)
    return UserInfo.model_validate(base)


# ---------------------------------------------------------------------------
# Exclusions and device input
# ---------------------------------------------------------------------------


def test_exclusions_normalise_and_separate_mirrors_from_probes() -> None:
    ex = ob.build_exclusions(["::ffff:192.0.2.9", None, "2001:DB8::1"], ["203.0.113.77"])
    assert ex.mirror_ips == {"192.0.2.9", "2001:db8::1"}
    assert ex.excluded == {"192.0.2.9", "2001:db8::1", "203.0.113.77"}
    assert ex.invalid == 0


def test_exclusions_skip_garbage_and_count_it() -> None:
    ex = ob.build_exclusions(["not-an-ip", "192.0.2.9"], ["", "999.1.1.1", "198.51.100.1"])
    assert ex.excluded == {"192.0.2.9", "198.51.100.1"}
    assert ex.mirror_ips == {"192.0.2.9"}
    assert ex.invalid == 3


def test_exclusions_default_is_empty() -> None:
    ex = ob.build_exclusions([])
    assert (ex.excluded, ex.mirror_ips, ex.invalid) == (frozenset(), frozenset(), 0)


USERS = {"alice": 1, "bob": 2}


def presence(
    active: dict[str, list[str]], ex: ob.Exclusions | None = None, **kw: int
) -> ob.NodePresence:
    return ob.build_node_presence(active, USERS, ex or ob.Exclusions(), **kw)


def test_presence_maps_names_to_ids_and_keys() -> None:
    got = presence({"alice": ["203.0.113.5", "203.0.113.6"], "bob": ["198.51.100.1"]})
    assert got.keys == {1: {"203.0.113.5", "203.0.113.6"}, 2: {"198.51.100.1"}}
    assert got.ips == {
        1: {"203.0.113.5": "203.0.113.5", "203.0.113.6": "203.0.113.6"},
        2: {"198.51.100.1": "198.51.100.1"},
    }
    assert (got.unknown_users, got.invalid_ips, got.mirror_ips_seen) == (0, 0, frozenset())


def test_ipv4_mapped_ipv6_is_the_same_device_as_the_ipv4_address() -> None:
    got = presence({"alice": ["::ffff:203.0.113.5", "203.0.113.5"]})
    assert got.keys == {1: {"203.0.113.5"}}
    assert got.ips == {1: {"203.0.113.5": "203.0.113.5"}}


def test_ipv6_addresses_of_one_slash_64_are_one_device() -> None:
    got = presence({"alice": ["2001:db8:0:1::1", "2001:db8:0:1:ffff::2", "2001:db8:0:2::1"]})
    assert got.keys == {1: {"2001:db8:0:1::/64", "2001:db8:0:2::/64"}}
    assert len(got.ips[1]) == 3  # every address is kept for ip_presence


def test_prefixes_are_passed_through() -> None:
    got = presence({"alice": ["203.0.113.5", "203.0.113.200"]}, ipv4_prefix=24)
    assert got.keys == {1: {"203.0.113.0/24"}}
    got = presence({"alice": ["2001:db8:0:1::1", "2001:db8:0:2::1"]}, ipv6_prefix=48)
    assert got.keys == {1: {"2001:db8::/48"}}


def test_mirror_source_ip_is_excluded_and_reported() -> None:
    ex = ob.build_exclusions(["192.0.2.9"], ["198.51.100.77"])
    got = presence({"alice": ["192.0.2.9", "203.0.113.5"], "bob": ["::ffff:192.0.2.9"]}, ex)
    assert got.keys == {1: {"203.0.113.5"}}  # bob has only the mirror address: no device
    assert 2 not in got.ips
    assert got.mirror_ips_seen == {"192.0.2.9"}


def test_probe_ip_is_excluded_but_is_not_a_mirror_problem() -> None:
    ex = ob.build_exclusions(["192.0.2.9"], ["198.51.100.77"])
    got = presence({"alice": ["198.51.100.77", "203.0.113.5"]}, ex)
    assert got.keys == {1: {"203.0.113.5"}}
    assert got.mirror_ips_seen == frozenset()


def test_unknown_names_are_counted_and_ignored_but_their_mirror_addresses_count() -> None:
    ex = ob.build_exclusions(["192.0.2.9"])
    got = presence({"stranger": ["192.0.2.9", "203.0.113.5"], "alice": ["203.0.113.6"]}, ex)
    assert got.keys == {1: {"203.0.113.6"}}
    assert got.unknown_users == 1
    assert got.mirror_ips_seen == {"192.0.2.9"}


def test_invalid_addresses_are_counted_not_devices() -> None:
    got = presence({"alice": ["garbage", "203.0.113.5:443", "203.0.113.5"], "stranger": ["x"]})
    assert got.keys == {1: {"203.0.113.5"}}
    assert got.invalid_ips == 3


def test_user_names_are_case_sensitive() -> None:
    got = presence({"Alice": ["203.0.113.5"]})
    assert got.keys == {}
    assert got.unknown_users == 1


def test_empty_listing_is_empty() -> None:
    got = presence({})
    assert (dict(got.keys), dict(got.ips), got.unknown_users) == ({}, {}, 0)


def test_a_user_with_no_ips_is_not_online() -> None:
    assert presence({"alice": []}).keys == {}


def test_tick_input_marks_failed_nodes_with_none_and_keeps_presence_of_the_rest() -> None:
    ok = presence({"alice": ["203.0.113.5"]})
    got = ob.assemble_tick_input([10, 20, 30], {10: ok, 20: None})
    assert got.node_sets == {10: {1: {"203.0.113.5"}}, 20: None, 30: None}
    assert set(got.presence) == {10}
    assert got.presence[10] == {1: {"203.0.113.5": "203.0.113.5"}}


def test_tick_input_ignores_results_of_nodes_that_are_not_polled() -> None:
    ok = presence({"alice": ["203.0.113.5"]})
    got = ob.assemble_tick_input([10], {10: ok, 99: ok})
    assert set(got.node_sets) == {10}
    assert set(got.presence) == {10}


def test_tick_input_for_no_nodes_is_empty() -> None:
    got = ob.assemble_tick_input([], {})
    assert (dict(got.node_sets), dict(got.presence)) == ({}, {})


# ---------------------------------------------------------------------------
# Node health rules
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("started", "uptime", "sent", "rtt", "expected"),
    [
        (1000, 100.0, 1100, 0.0, 0.0),  # clocks agree
        (1005, 100.0, 1100, 0.0, 5.0),  # node ahead
        (995, 100.0, 1100, 0.0, -5.0),  # node behind
        (1000, 100.0, 1100, 2.0, -1.0),  # the answer was stamped 1 s after the request left
        (1000, 100.0, 1100, 0.5, -0.25),
        (1000, 100.5, 1100, 0.0, 0.5),
        (1000, 100.0, 1100, -3.0, 0.0),  # a negative round trip counts as zero
        (1000, 100.0, 1100, float("nan"), 0.0),
        (1000, 100.0, 1100, float("inf"), 0.0),
        (1000, 100.123456, 1100, 0.0, 0.123),  # rounded to milliseconds
    ],
)
def test_clock_skew(started: int, uptime: float, sent: int, rtt: float, expected: float) -> None:
    assert ob.clock_skew_s(started, uptime, sent, rtt) == expected


@pytest.mark.parametrize(
    ("previous", "ok", "expected"),
    [(0, True, 0), (7, True, 0), (0, False, 1), (2, False, 3), (-4, False, 1)],
)
def test_next_streak(previous: int, ok: bool, expected: int) -> None:
    assert ob.next_streak(previous, ok) == expected


@pytest.mark.parametrize(
    ("current", "ok", "streak", "expected"),
    [
        ("active", True, 0, "active"),
        ("active", False, 1, "active"),
        ("active", False, 2, "active"),
        ("active", False, 3, "error"),  # exactly the 3rd consecutive failure
        ("active", False, 4, "error"),
        ("error", False, 9, "error"),
        ("error", True, 0, "active"),  # back on the first success
        ("paused", True, 0, "paused"),
        ("paused", False, 5, "paused"),
        ("provisioning", True, 0, "provisioning"),
        ("new", False, 5, "new"),
        ("removed", True, 0, "removed"),
    ],
)
def test_next_status(current: str, ok: bool, streak: int, expected: str) -> None:
    assert ob.next_status(current, ok, streak) == expected


def test_the_error_threshold_is_three() -> None:
    assert ob.FAIL_STREAK_ERROR == 3
    assert ob.POLLABLE_STATUSES == ("active", "error")


@pytest.mark.parametrize(
    ("stored", "observed", "expected"),
    [(None, 100, False), (100, 100, False), (100, 101, True), (100, 99, True), (0, 5, True)],
)
def test_detect_restart(stored: int | None, observed: int, expected: bool) -> None:
    assert ob.detect_restart(stored, observed) is expected


@pytest.mark.parametrize(
    ("seen", "api", "own", "expected"),
    [
        ("r1", "r1", None, False),  # unchanged
        ("r2", "r1", None, True),  # someone else changed the config
        ("r2", "r1", "r2", False),  # our own mutation produced it
        ("r2", "r1", "r1", True),
        ("r2", None, None, False),  # no full poll yet: it is pending anyway
        (None, "r1", None, False),
        (None, None, None, False),
    ],
)
def test_revision_changed(
    seen: str | None, api: str | None, own: str | None, expected: bool
) -> None:
    assert ob.revision_changed(seen, api, own) is expected


# ---------------------------------------------------------------------------
# Error vocabulary
# ---------------------------------------------------------------------------


def _transport(detail: str) -> TelemtTransportError:
    return TelemtTransportError(f"telemt GET /v1/users: {detail}", endpoint="GET /v1/users")


@pytest.mark.parametrize(
    ("exc", "token"),
    [
        (TimeoutError(), "timeout"),
        (_transport("timeout"), "timeout"),
        (_transport("ConnectError"), "transport"),
        (_transport("RemoteProtocolError"), "transport"),
        (_transport("ConnectTimeout"), "timeout"),
        (_transport("ReadTimeout"), "timeout"),
        (_transport("WriteTimeout"), "timeout"),
        (_transport("PoolTimeout"), "timeout"),
        (_transport("a timeout happened"), "transport"),  # only the client's own wording counts
        (_transport("Timeouts"), "transport"),
        (TelemtTransportError("no separator"), "transport"),
        (TelemtAuthError("x", status=401, code="unauthorized"), "auth"),
        (TelemtAuthError("x", status=403, code="forbidden"), "auth"),
        (TelemtAuthError("x", status=403), "auth"),
        (TelemtAuthError("x", status=403, code="read_only"), "read_only"),
        (TelemtServerError("x", status=500), "http_500"),
        (TelemtServerError("x", status=503, code="maestro_unavailable"), "http_503"),
        (TelemtServerError("x", status=502), "http_502"),
        (TelemtServerError("x", status=429), "http_429"),
        (TelemtServerError("x", status=409, code="reload_in_progress"), "http_409"),
        (TelemtServerError("x", status=400), "http_400"),  # boundary: the first error status
        (TelemtServerError("x", status=399), "bad_response"),
        (TelemtServerError("x", status=200), "bad_response"),  # a 2xx that is not an envelope
        (TelemtServerError("x"), "bad_response"),  # too large / encoded / cut
        (TelemtBadRequest("x", status=400), "http_400"),
        (TelemtBadRequest("x", status=422), "http_422"),
        (TelemtBadRequest("x"), "http_400"),
        (TelemtConflict("x", status=409), "http_409"),
        (TelemtConflict("x"), "http_409"),
        (TelemtNotFound("x", status=404), "http_404"),
        (TelemtNotFound("x"), "http_404"),
        (TelemtError("x"), "bad_response"),
        (NodeCredentialError("x"), "credential"),
        (ValueError("secret=" + SECRET), "internal"),
        (RuntimeError("boom"), "internal"),
        (httpx.ConnectError("refused"), "internal"),
    ],
)
def test_classify_error(exc: BaseException, token: str) -> None:
    assert ob.classify_error(exc) == token


@pytest.mark.parametrize("status", [0, 99, 600, 1000, -1])
def test_a_nonsense_status_never_reaches_the_token(status: int) -> None:
    assert ob.classify_error(TelemtServerError("x", status=status)) in {"http_500", "bad_response"}
    assert ob.classify_error(TelemtBadRequest("x", status=status)) == "http_400"
    assert ob.classify_error(TelemtConflict("x", status=status)) == "http_409"
    assert ob.classify_error(TelemtNotFound("x", status=status)) == "http_404"


@PROP
@given(
    status=st.integers(min_value=-5, max_value=1000),
    text=st.text(max_size=40),
)
def test_a_token_is_always_from_the_vocabulary_whatever_the_exception_says(
    status: int, text: str
) -> None:
    for exc in (
        TelemtServerError(text, status=status),
        TelemtBadRequest(text, status=status),
        TelemtAuthError(text, status=status, code="read_only"),
        TelemtTransportError(text),
        TelemtConflict(text, status=status),
        ValueError(text),
    ):
        assert TOKEN_RE.fullmatch(ob.classify_error(exc))


def test_the_exception_text_never_reaches_the_token() -> None:
    planted = TelemtServerError(f"leak {SECRET} ee{SECRET}", status=500)
    assert SECRET not in ob.classify_error(planted)
    assert SECRET not in ob.classify_error(ValueError(f"Authorization: Bearer {SECRET}"))


@pytest.mark.parametrize(
    ("current", "source", "error", "expected"),
    [
        # fast: a failure always wins, a success clears only a fast error
        (None, "fast", "timeout", "timeout"),
        ("auth", "fast", "timeout", "timeout"),
        ("full:http_500", "fast", "timeout", "timeout"),
        (None, "fast", None, None),
        ("timeout", "fast", None, None),
        ("full:http_500", "fast", None, "full:http_500"),
        # full: over nothing or a full error, never over a fast error; success clears its own
        (None, "full", "http_500", "full:http_500"),
        ("full:timeout", "full", "http_500", "full:http_500"),
        ("timeout", "full", "http_500", "timeout"),
        (None, "full", None, None),
        ("full:http_500", "full", None, None),
        ("timeout", "full", None, "timeout"),
    ],
)
def test_next_poll_error(
    current: str | None, source: ob.PollSource, error: str | None, expected: str | None
) -> None:
    assert ob.next_poll_error(current, source, error) == expected


@pytest.mark.parametrize("source", ["", "fullX", "FAST", "slow"])
def test_next_poll_error_refuses_an_unknown_source(source: str) -> None:
    with pytest.raises(ValueError, match="unknown poll source"):
        ob.next_poll_error(None, source, "timeout")  # type: ignore[arg-type]


def test_the_full_error_prefix_is_stable() -> None:
    assert ob.FULL_ERROR_PREFIX == "full:"


# ---------------------------------------------------------------------------
# Small normalisers
# ---------------------------------------------------------------------------


def test_sanitize_version() -> None:
    assert ob.sanitize_version("3.5.11") == "3.5.11"
    assert ob.sanitize_version("a" * 64) == "a" * 64
    assert ob.sanitize_version("a" * 65) == "a" * 64
    assert ob.sanitize_version("3.5\n11\x00") == "3.5?11?"
    assert ob.sanitize_version("vér") == "v?r"
    assert ob.sanitize_version("") == ""


def test_normalize_domains() -> None:
    long_ok = "a" * 249 + ".com"  # 253 characters
    assert len(long_ok) == 253
    got = ob.normalize_domains(
        ["WWW.Example.COM.", " tls.example.com ", "", "  ", long_ok, long_ok + "x"]
    )
    assert got == {"www.example.com", "tls.example.com", long_ok}


def test_normalize_domains_empty() -> None:
    assert ob.normalize_domains([]) == frozenset()


def test_clamp_expiry_matches_what_the_formatter_accepts() -> None:
    assert to_telemt_rfc3339(ob.MIN_EXPIRY) == "0001-01-01T00:00:00Z"
    assert to_telemt_rfc3339(ob.MAX_EXPIRY) == "9999-12-31T23:59:59Z"
    with pytest.raises(ValueError, match="out of range"):
        to_telemt_rfc3339(ob.MIN_EXPIRY - 1)
    with pytest.raises(ValueError, match="out of range"):
        to_telemt_rfc3339(ob.MAX_EXPIRY + 1)
    assert ob.clamp_expiry(ob.MIN_EXPIRY - 1) == ob.MIN_EXPIRY
    assert ob.clamp_expiry(ob.MAX_EXPIRY + 1) == ob.MAX_EXPIRY
    assert ob.clamp_expiry(ob.MIN_EXPIRY) == ob.MIN_EXPIRY
    assert ob.clamp_expiry(ob.MAX_EXPIRY) == ob.MAX_EXPIRY
    assert ob.clamp_expiry(1_800_000_000) == 1_800_000_000
    assert ob.clamp_expiry(-62167219200) == ob.MIN_EXPIRY  # year 0000


def test_clamp_octets() -> None:
    assert ob.clamp_octets(0) == 0
    assert ob.clamp_octets(5) == 5
    assert ob.clamp_octets(2**63 - 1) == 2**63 - 1
    assert ob.clamp_octets(2**63) == 2**63 - 1
    assert ob.clamp_octets(2**64 - 1) == 2**63 - 1
    assert ob.clamp_octets(-1) == 0


def test_setting_key() -> None:
    assert ob.observe_setting_key(7) == "observe.node.7"
    assert ob.OBSERVE_KEY_PREFIX == "observe.node."


# ---------------------------------------------------------------------------
# UserInfo -> observed state
# ---------------------------------------------------------------------------


def test_observed_user_reads_the_secret_fingerprint_from_the_tls_link() -> None:
    obs = ob.observed_user(info(links={"tls": [link(SECRET)]}))
    assert obs.secret_fp == secret_fingerprint(SECRET)


def test_the_node_domain_selects_the_preferred_link() -> None:
    # all links of a user carry one secret; the domain only picks the preferred link
    links = {
        "tls": [link(SECRET, "a.example.com")],
        "tls_domains": [{"domain": "b.example.com", "link": link(SECRET, "b.example.com")}],
    }
    obs = ob.observed_user(info(links=links), "b.example.com")
    assert obs.secret_fp == secret_fingerprint(SECRET)


def test_without_links_the_secret_is_unknown_not_different() -> None:
    assert ob.observed_user(info()).secret_fp is None
    assert ob.observed_user(info(links={"tls": ["garbage"]})).secret_fp is None


def test_conflicting_links_make_the_secret_unknown() -> None:
    obs = ob.observed_user(info(links={"tls": [link(SECRET), link(SECRET_2)]}))
    assert obs.secret_fp is None


def test_limits_hash_is_the_desired_sides_hash() -> None:
    obs = ob.observed_user(info())
    assert obs.limits == NULL_LIMITS
    assert obs.limits_hash == NULL_LIMITS_HASH == limits_hash(NULL_LIMITS)
    fields = {
        "user_ad_tag": SECRET_2,
        "max_tcp_conns": 16,
        "data_quota_bytes": 10**9,
        "rate_limit_up_bps": 1_000_000,
        "rate_limit_down_bps": 2_000_000,
        "max_unique_ips": 2,
    }
    full = ob.observed_user(info(**fields))
    assert full.limits == Limits(**fields)
    assert full.limits_hash == limits_hash(Limits(**fields))
    assert full.limits_hash != NULL_LIMITS_HASH
    for name, value in fields.items():  # every single field changes the hash
        single = ob.observed_user(info(**{name: value}))
        assert single.limits_hash == limits_hash(Limits(**{name: value}))
        assert single.limits_hash != NULL_LIMITS_HASH


def test_a_zero_data_quota_is_kept_as_zero() -> None:
    obs = ob.observed_user(info(data_quota_bytes=0))
    assert obs.limits.data_quota_bytes == 0
    assert obs.limits_hash != NULL_LIMITS_HASH


def test_an_unreadable_ad_tag_still_looks_limited() -> None:
    obs = ob.observed_user(info(user_ad_tag="not-hex"))
    assert not obs.limits.is_empty
    assert obs.limits_hash != NULL_LIMITS_HASH
    assert obs.limits.max_tcp_conns is None
    other = ob.observed_user(info(user_ad_tag="not-hex", max_tcp_conns=3))
    assert other.limits.max_tcp_conns == 3


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (None, None),
        ("2026-12-31T20:59:00+00:00", 1798750740),
        ("2026-12-31T20:59:00Z", 1798750740),
        ("2026-12-31T23:59:00+03:00", 1798750740),
        ("2026-12-31T20:59:00.123456789+00:00", 1798750740),
        ("0000-01-01T00:00:00+00:00", ob.MIN_EXPIRY),  # not representable: clamped
        ("0001-01-01T00:00:00+00:00", ob.MIN_EXPIRY),
        ("9999-12-31T23:59:59+00:00", ob.MAX_EXPIRY),
        ("2026-12-31T20:59:60+00:00", 1798750799),  # a leap second counts as :59
    ],
)
def test_observed_expiry(text: str | None, expected: int | None) -> None:
    assert ob.observed_user(info(expiration_rfc3339=text)).expires_at == expected


def test_observed_user_carries_flags_and_counters() -> None:
    obs = ob.observed_user(
        info("bob", enabled=False, in_runtime=False, current_connections=3, total_octets=999)
    )
    assert (obs.username, obs.enabled, obs.in_runtime) == ("bob", False, False)
    assert (obs.current_connections, obs.total_octets) == (3, 999)


def test_to_observed_is_the_classifiers_view() -> None:
    obs = ob.observed_user(
        info(
            enabled=False,
            in_runtime=False,
            expiration_rfc3339="2026-12-31T20:59:00+00:00",
            max_unique_ips=2,
            links={"tls": [link(SECRET)]},
        )
    )
    seen = obs.to_observed()
    assert seen.present is True
    assert seen.enabled is False
    assert seen.in_runtime is False
    assert seen.expiration == 1798750740
    assert seen.secret_fp == secret_fingerprint(SECRET)
    assert seen.limits == Limits(max_unique_ips=2)
    assert seen.limits_hash == obs.limits_hash


def test_to_observed_survives_the_odd_values() -> None:
    ob.observed_user(info(expiration_rfc3339="0000-01-01T00:00:00+00:00")).to_observed()
    ob.observed_user(info(user_ad_tag="zz")).to_observed()


# ---------------------------------------------------------------------------
# obs_* rows
# ---------------------------------------------------------------------------


def test_obs_row_present_copies_the_observation() -> None:
    obs = ob.observed_user(
        info(expiration_rfc3339="2026-12-31T20:59:00+00:00", links={"tls": [link(SECRET)]})
    )
    row = ob.obs_row_present(5, obs, None, 1000)
    assert row == ob.ObsRow(
        user_id=5,
        present=True,
        enabled=True,
        expires_at=1798750740,
        secret_fp=secret_fingerprint(SECRET),
        limits_hash=NULL_LIMITS_HASH,
        in_runtime=True,
        not_in_runtime_since=None,
    )


@pytest.mark.parametrize(
    ("in_runtime", "previous", "expected"),
    [
        (True, None, None),
        (True, 500, None),  # the runtime has the user now: cleared
        (False, None, 1000),  # starts now
        (False, 500, 500),  # keeps the first instant
        (False, 0, 0),  # 0 is a value, not "unset"
    ],
)
def test_not_in_runtime_since(in_runtime: bool, previous: int | None, expected: int | None) -> None:
    obs = ob.observed_user(info(in_runtime=in_runtime))
    assert ob.obs_row_present(1, obs, previous, 1000).not_in_runtime_since == expected


def test_obs_row_absent_is_the_not_on_the_node_row() -> None:
    assert ob.obs_row_absent(9) == ob.ObsRow(
        user_id=9,
        present=False,
        enabled=False,
        expires_at=None,
        secret_fp=None,
        limits_hash=NULL_LIMITS_HASH,
        in_runtime=False,
        not_in_runtime_since=None,
    )


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

NOW = 1_800_000_000
FUTURE = NOW + 86_400
PAST = NOW - 86_400


def panel(
    uid: int,
    name: str,
    *,
    secret: str = SECRET,
    status: str = "active",
    expires_at: int | None = FUTURE,
    system: bool = False,
) -> ob.PanelUser:
    return ob.PanelUser(
        id=uid, username=name, status=status, expires_at=expires_at, secret=secret, is_system=system
    )


def node_user(
    name: str,
    *,
    secret: str = SECRET,
    enabled: bool = True,
    expires_at: int | None = FUTURE,
    **fields: object,
) -> ob.ObservedUser:
    extra: dict[str, object] = dict(fields)
    if expires_at is not None:
        extra["expiration_rfc3339"] = to_telemt_rfc3339(expires_at).replace("Z", "+00:00")
    return ob.observed_user(info(name, enabled=enabled, links={"tls": [link(secret)]}, **extra))


def classes(outcome: ob.ClassifyOutcome) -> set[tuple[str, str]]:
    return {(d.kind.value, d.username) for d in outcome.discrepancies}


def test_a_converged_node_has_no_discrepancies() -> None:
    out = ob.classify_node([panel(1, "alice")], {"alice": node_user("alice")}, "active", NOW)
    assert out.discrepancies == ()
    assert out.unknown_users == 0
    assert out.skipped == frozenset()


def test_every_class_is_found() -> None:
    users = [
        panel(1, "gone"),  # missing_user
        panel(2, "expired", expires_at=PAST),  # expire_disable: node still enabled
        panel(3, "badsecret", secret=SECRET_2),  # secret_mismatch
        panel(4, "badexpiry", expires_at=FUTURE),  # expiry_mismatch
        panel(5, "disabled", status="disabled"),  # enabled_mismatch (node enabled)
        panel(6, "limited"),  # limits_clear
        panel(7, "_probe", system=True, expires_at=None),  # probe_create (not on the node)
        panel(8, "deleted", status="deleted"),  # unknown_user (deleted_in_panel)
    ]
    listing = {
        "expired": node_user("expired", expires_at=PAST),
        "badsecret": node_user("badsecret", secret=SECRET),
        "badexpiry": node_user("badexpiry", expires_at=FUTURE + 60),
        "disabled": node_user("disabled"),
        "limited": node_user("limited", max_unique_ips=2),
        "deleted": node_user("deleted"),
        "stranger": node_user("stranger"),  # unknown_user (not_in_panel)
    }
    out = ob.classify_node(users, listing, "active", NOW)
    assert classes(out) == {
        ("missing_user", "gone"),
        ("expire_disable", "expired"),
        ("secret_mismatch", "badsecret"),
        ("expiry_mismatch", "badexpiry"),
        ("enabled_mismatch", "disabled"),
        ("limits_clear", "limited"),
        ("probe_create", "_probe"),
        ("unknown_user", "deleted"),
        ("unknown_user", "stranger"),
    }
    # only the name that is no panel user at all counts as an unknown user of the node
    assert out.unknown_users == 1


def test_probe_on_the_node_without_a_panel_row_is_not_unknown() -> None:
    listing = {"alice": node_user("alice"), "_probe": node_user("_probe")}
    out = ob.classify_node([panel(1, "alice")], listing, "active", NOW)
    assert out.discrepancies == ()
    assert out.unknown_users == 0


def test_an_expired_user_that_is_already_disabled_is_converged() -> None:
    users = [panel(1, "alice", expires_at=PAST)]
    listing = {"alice": node_user("alice", enabled=False, expires_at=PAST)}
    assert ob.classify_node(users, listing, "active", NOW).discrepancies == ()


def test_the_expiry_second_is_already_expired() -> None:
    users = [panel(1, "alice", expires_at=NOW)]
    listing = {"alice": node_user("alice", expires_at=NOW)}
    assert classes(ob.classify_node(users, listing, "active", NOW)) == {("expire_disable", "alice")}
    assert ob.classify_node(users, listing, "active", NOW - 1).discrepancies == ()


def test_an_unobservable_secret_is_never_a_mismatch() -> None:
    bare = ob.observed_user(info("alice", expiration_rfc3339=to_telemt_rfc3339(FUTURE)))
    out = ob.classify_node([panel(1, "alice")], {"alice": bare}, "active", NOW)
    assert out.discrepancies == ()


def test_a_panel_user_with_invalid_data_is_skipped_and_not_called_unknown() -> None:
    bad = ob.PanelUser(
        id=2, username="broken", status="active", expires_at=None, secret="short", is_system=False
    )
    out = ob.classify_node(
        [panel(1, "alice"), bad],
        {"alice": node_user("alice"), "broken": node_user("broken")},
        "active",
        NOW,
    )
    assert out.skipped == {"broken"}
    assert out.discrepancies == ()
    assert out.unknown_users == 0


def test_a_removed_node_wants_nobody() -> None:
    out = ob.classify_node([panel(1, "alice")], {"alice": node_user("alice")}, "removed", NOW)
    assert classes(out) == {("unknown_user", "alice")}


def test_panel_user_repr_hides_the_secret() -> None:
    assert SECRET not in repr(panel(1, "alice"))


def test_desired_by_name_skips_invalid_users_only() -> None:
    wanted, skipped = ob.desired_by_name(
        [panel(1, "alice"), panel(2, "x", expires_at=2**62)], "active", NOW
    )
    assert set(wanted) == {"alice"}
    assert skipped == {"x"}


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def _discrepancies(names: list[str]) -> list:
    users = [panel(i + 1, n) for i, n in enumerate(names)]
    return list(ob.classify_node(users, {}, "active", NOW).discrepancies)


def test_summary_has_every_class_and_only_the_classes_that_occurred_as_samples() -> None:
    found = _discrepancies(["b", "a"])
    summary = ob.build_observation_summary(1234, found, 3)
    assert summary["at"] == 1234
    assert summary["unknown_users"] == 3
    assert set(summary["counts"]) == {c.value for c in DiscrepancyClass}
    assert summary["counts"]["missing_user"] == 2
    assert all(n == 0 for k, n in summary["counts"].items() if k != "missing_user")
    assert summary["samples"] == {"missing_user": ["a", "b"]}  # the classifier's order


def test_summary_of_nothing() -> None:
    summary = ob.build_observation_summary(5, [], 0)
    zero = dict.fromkeys((c.value for c in DiscrepancyClass), 0)
    assert summary == {"at": 5, "counts": zero, "samples": {}, "unknown_users": 0}


@pytest.mark.parametrize(("count", "shown"), [(19, 19), (20, 20), (21, 20), (45, 20)])
def test_summary_samples_are_capped_but_counts_are_not(count: int, shown: int) -> None:
    names = [f"u{i:03d}" for i in range(count)]
    summary = ob.build_observation_summary(1, _discrepancies(names), 0)
    assert summary["counts"]["missing_user"] == count
    assert summary["samples"]["missing_user"] == names[:shown]
    assert ob.SAMPLE_LIMIT == 20


def test_dumped_summary_is_compact_sorted_json() -> None:
    summary = ob.build_observation_summary(9, _discrepancies(["a"]), 1)
    text = ob.dump_summary(summary)
    assert " " not in text
    assert json.loads(text) == summary
    assert text == json.dumps(summary, sort_keys=True, separators=(",", ":"))
    order = [text.index(f'"{key}"') for key in ("at", "counts", "samples", "unknown_users")]
    assert order == sorted(order)


def test_summary_text_holds_no_secret_material() -> None:
    users = [panel(1, "badsecret", secret=SECRET)]
    listing = {"badsecret": node_user("badsecret", secret=SECRET_2)}
    out = ob.classify_node(users, listing, "active", NOW)
    text = ob.dump_summary(ob.build_observation_summary(1, out.discrepancies, out.unknown_users))
    for needle in (SECRET, SECRET_2, secret_fingerprint(SECRET), secret_fingerprint(SECRET_2)):
        assert needle not in text


# ---------------------------------------------------------------------------
# Properties of the device input
# ---------------------------------------------------------------------------

ip_strategy = st.one_of(
    st.ip_addresses(v=4).map(str),
    st.ip_addresses(v=4).map(lambda a: f"::ffff:{a}"),
    st.ip_addresses(v=6).map(str),
    st.text(max_size=12),
)


@PROP
@given(
    reported=st.dictionaries(
        st.sampled_from(["alice", "bob", "carol", "stranger"]),
        st.lists(ip_strategy, max_size=6),
        max_size=4,
    ),
    mirrors=st.lists(st.ip_addresses(v=4).map(str), max_size=3),
    probes=st.lists(st.ip_addresses(v=4).map(str), max_size=3),
)
def test_presence_invariants(
    reported: dict[str, list[str]], mirrors: list[str], probes: list[str]
) -> None:
    ids = {"alice": 1, "bob": 2, "carol": 3}
    ex = ob.build_exclusions(mirrors, probes)
    got = ob.build_node_presence(reported, ids, ex)
    # only known users are online, with at least one counted address
    assert set(got.keys) == set(got.ips) <= set(ids.values())
    assert all(got.keys[u] for u in got.keys)
    for user_id, addresses in got.ips.items():
        assert frozenset(addresses.values()) == got.keys[user_id]
        for address in addresses:
            assert address not in ex.excluded  # an excluded address is never a device
    assert got.mirror_ips_seen <= ex.mirror_ips
    assert got.unknown_users == sum(1 for name in reported if name not in ids)
    # repeating an address changes nothing
    doubled = {name: [*ips, *ips] for name, ips in reported.items()}
    assert ob.build_node_presence(doubled, ids, ex).keys == got.keys


# ---------------------------------------------------------------------------
# Contracts of the value types
# ---------------------------------------------------------------------------


def test_every_dataclass_of_the_module_is_frozen_and_slotted() -> None:
    import dataclasses

    found = [
        obj
        for obj in vars(ob).values()
        if isinstance(obj, type) and dataclasses.is_dataclass(obj) and obj.__module__ == ob.__name__
    ]
    assert len(found) == 7
    for cls in found:
        assert cls.__dataclass_params__.frozen, cls.__name__  # type: ignore[attr-defined]
        assert cls.__dataclass_params__.slots, cls.__name__  # type: ignore[attr-defined]


def test_defaults_of_the_value_types() -> None:
    ex = ob.Exclusions()
    assert (ex.excluded, ex.mirror_ips, ex.invalid) == (frozenset(), frozenset(), 0)
    got = ob.NodePresence()
    assert (dict(got.keys), dict(got.ips), got.mirror_ips_seen) == ({}, {}, frozenset())
    assert (got.unknown_users, got.invalid_ips) == (0, 0)
    out = ob.ClassifyOutcome(discrepancies=(), unknown_users=0)
    assert out.skipped == frozenset()


def test_the_error_vocabulary_constant_matches_what_classify_error_returns() -> None:
    assert {
        "timeout",
        "transport",
        "auth",
        "read_only",
        "credential",
        "bad_response",
        "internal",
    } == ob.ERROR_TOKENS
    samples = [
        TimeoutError(),
        _transport("ConnectError"),
        TelemtAuthError("x", status=401),
        TelemtAuthError("x", status=403, code="read_only"),
        NodeCredentialError("x"),
        TelemtError("x"),
        RuntimeError("x"),
    ]
    assert {ob.classify_error(e) for e in samples} == ob.ERROR_TOKENS


@pytest.mark.parametrize(
    ("status", "token"),
    [(99, "http_400"), (100, "http_100"), (599, "http_599"), (600, "http_400")],
)
def test_the_http_token_covers_exactly_the_three_digit_statuses(status: int, token: str) -> None:
    assert ob.classify_error(TelemtBadRequest("x", status=status)) == token


def test_dump_summary_keeps_non_ascii_text_readable() -> None:
    assert ob.dump_summary({"x": "é"}) == '{"x":"é"}'
