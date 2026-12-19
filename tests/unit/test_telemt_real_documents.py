# ruff: noqa: E501  (golden documents are single lines)
"""Golden documents: the exact bytes a REAL telemt 3.5.11 answered (cargo debug build of the tag,
captured with a throw-away config: tls domains ``tls.example.com`` + ``cdn.example.org``, link host
``203.0.113.10``; secrets and names are made up, the revision hashes are the real ones).

They are the strongest check of the models and of the client's envelope handling: nothing here
was written from the Rust source, it is what the process printed. The statuses are part of the
fact (a create is 202 with ``in_runtime=false``, a delete 202 with ``in_runtime=true``).
"""

from __future__ import annotations

import json

import httpx
import pytest

from mtpanel.crypto import secret_fingerprint
from mtpanel.telemt import (
    TelemtAuthError,
    TelemtConflict,
    TelemtNotFound,
    UserLimits,
    secret_from_links,
)
from tests.unit.test_telemt_support import AUTH, Wire, client_for

BASE_SECRET = "00112233445566778899aabbccddeeff"
ALICE_SECRET = "ffeeddccbbaa99887766554433221100"
JSON_TYPE = {"content-type": "application/json; charset=utf-8"}

REAL: dict[str, tuple[int, str]] = {
    "health": (
        200,
        '{"ok":true,"data":{"status":"ok","read_only":false},"revision":"7e23b509d828a27f34a23bd60ab2c82cc2e0eefb4e7a05f6228143134d6c115e"}',
    ),
    "ready": (
        200,
        '{"ok":true,"data":{"ready":true,"status":"ready","admission_open":true,"healthy_upstreams":1,"total_upstreams":1},"revision":"7e23b509d828a27f34a23bd60ab2c82cc2e0eefb4e7a05f6228143134d6c115e"}',
    ),
    "system_info": (
        200,
        '{"ok":true,"data":{"version":"3.5.11","target_arch":"x86_64","target_os":"linux","build_profile":"unknown","process_started_at_epoch_secs":1792966935,"uptime_seconds":13.0,"config_path":"/etc/telemt/telemt.toml","config_hash":"7e23b509d828a27f34a23bd60ab2c82cc2e0eefb4e7a05f6228143134d6c115e","config_reload_count":0},"revision":"7e23b509d828a27f34a23bd60ab2c82cc2e0eefb4e7a05f6228143134d6c115e"}',
    ),
    "summary": (
        200,
        '{"ok":true,"data":{"uptime_seconds":12.302327291,"connections_total":0,"connections_bad_total":0,"connections_bad_by_class":[],"handshake_failures_by_class":[],"handshake_timeouts_total":0,"configured_users":1},"revision":"7e23b509d828a27f34a23bd60ab2c82cc2e0eefb4e7a05f6228143134d6c115e"}',
    ),
    "posture": (
        200,
        '{"ok":true,"data":{"api_read_only":false,"api_whitelist_enabled":true,"api_whitelist_entries":1,"api_auth_header_enabled":true,"proxy_protocol_enabled":false,"log_level":"normal","telemetry_core_enabled":true,"telemetry_user_enabled":true,"telemetry_me_level":"normal"},"revision":"7e23b509d828a27f34a23bd60ab2c82cc2e0eefb4e7a05f6228143134d6c115e"}',
    ),
    "active_ips": (
        200,
        '{"ok":true,"data":[],"revision":"7e23b509d828a27f34a23bd60ab2c82cc2e0eefb4e7a05f6228143134d6c115e"}',
    ),
    "users": (
        200,
        '{"ok":true,"data":[{"username":"base","enabled":true,"in_runtime":true,"user_ad_tag":null,"max_tcp_conns":null,"expiration_rfc3339":null,"data_quota_bytes":null,"rate_limit_up_bps":null,"rate_limit_down_bps":null,"max_unique_ips":null,"current_connections":0,"active_unique_ips":0,"active_unique_ips_list":[],"recent_unique_ips":0,"recent_unique_ips_list":[],"total_octets":0,"links":{"classic":[],"secure":[],"tls":["tg://proxy?server=203.0.113.10&port=443&secret=ee00112233445566778899aabbccddeeff746c732e6578616d706c652e636f6d","tg://proxy?server=203.0.113.10&port=443&secret=ee00112233445566778899aabbccddeeff63646e2e6578616d706c652e6f7267"],"tls_domains":[{"domain":"cdn.example.org","link":"tg://proxy?server=203.0.113.10&port=443&secret=ee00112233445566778899aabbccddeeff63646e2e6578616d706c652e6f7267"}]}}],"revision":"7e23b509d828a27f34a23bd60ab2c82cc2e0eefb4e7a05f6228143134d6c115e"}',
    ),
    "create": (
        202,
        '{"ok":true,"data":{"user":{"username":"alice","enabled":true,"in_runtime":false,"user_ad_tag":null,"max_tcp_conns":16,"expiration_rfc3339":"2026-10-17T20:59:00+00:00","data_quota_bytes":null,"rate_limit_up_bps":1000,"rate_limit_down_bps":null,"max_unique_ips":2,"current_connections":0,"active_unique_ips":0,"active_unique_ips_list":[],"recent_unique_ips":0,"recent_unique_ips_list":[],"total_octets":0,"links":{"classic":[],"secure":[],"tls":["tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa99887766554433221100746c732e6578616d706c652e636f6d","tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa9988776655443322110063646e2e6578616d706c652e6f7267"],"tls_domains":[{"domain":"cdn.example.org","link":"tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa9988776655443322110063646e2e6578616d706c652e6f7267"}]}},"secret":"ffeeddccbbaa99887766554433221100"},"revision":"11d4893d91503479b2f563e441894f2311f2dda52c038e2250bb9c5f3e27098f"}',
    ),
    "user": (
        200,
        '{"ok":true,"data":{"username":"alice","enabled":true,"in_runtime":true,"user_ad_tag":null,"max_tcp_conns":16,"expiration_rfc3339":"2026-10-17T20:59:00+00:00","data_quota_bytes":null,"rate_limit_up_bps":1000,"rate_limit_down_bps":null,"max_unique_ips":2,"current_connections":0,"active_unique_ips":0,"active_unique_ips_list":[],"recent_unique_ips":0,"recent_unique_ips_list":[],"total_octets":0,"links":{"classic":[],"secure":[],"tls":["tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa99887766554433221100746c732e6578616d706c652e636f6d","tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa9988776655443322110063646e2e6578616d706c652e6f7267"],"tls_domains":[{"domain":"cdn.example.org","link":"tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa9988776655443322110063646e2e6578616d706c652e6f7267"}]}},"revision":"11d4893d91503479b2f563e441894f2311f2dda52c038e2250bb9c5f3e27098f"}',
    ),
    "patch": (
        200,
        '{"ok":true,"data":{"username":"alice","enabled":false,"in_runtime":true,"user_ad_tag":null,"max_tcp_conns":16,"expiration_rfc3339":null,"data_quota_bytes":null,"rate_limit_up_bps":1000,"rate_limit_down_bps":null,"max_unique_ips":2,"current_connections":0,"active_unique_ips":0,"active_unique_ips_list":[],"recent_unique_ips":0,"recent_unique_ips_list":[],"total_octets":0,"links":{"classic":[],"secure":[],"tls":["tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa99887766554433221100746c732e6578616d706c652e636f6d","tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa9988776655443322110063646e2e6578616d706c652e6f7267"],"tls_domains":[{"domain":"cdn.example.org","link":"tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa9988776655443322110063646e2e6578616d706c652e6f7267"}]}},"revision":"229c9be2e2e7f58a0a3083dfd229ccad288e4b2b0242345319f6c490a9430e98"}',
    ),
    "disable": (
        200,
        '{"ok":true,"data":{"username":"alice","enabled":false,"in_runtime":true,"user_ad_tag":null,"max_tcp_conns":16,"expiration_rfc3339":null,"data_quota_bytes":null,"rate_limit_up_bps":1000,"rate_limit_down_bps":null,"max_unique_ips":2,"current_connections":0,"active_unique_ips":0,"active_unique_ips_list":[],"recent_unique_ips":0,"recent_unique_ips_list":[],"total_octets":0,"links":{"classic":[],"secure":[],"tls":["tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa99887766554433221100746c732e6578616d706c652e636f6d","tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa9988776655443322110063646e2e6578616d706c652e6f7267"],"tls_domains":[{"domain":"cdn.example.org","link":"tg://proxy?server=203.0.113.10&port=443&secret=eeffeeddccbbaa9988776655443322110063646e2e6578616d706c652e6f7267"}]}},"revision":"229c9be2e2e7f58a0a3083dfd229ccad288e4b2b0242345319f6c490a9430e98"}',
    ),
    "delete": (
        202,
        '{"ok":true,"data":{"username":"alice","in_runtime":true},"revision":"11d18ff5ff7709fe97bfabb37e61c72a7cbbf94a9a6b567be33fa8991c680b49"}',
    ),
    "delete_last": (
        409,
        '{"ok":false,"error":{"code":"last_user_forbidden","message":"Cannot delete the last configured user"},"request_id":14}',
    ),
    "unknown": (
        404,
        '{"ok":false,"error":{"code":"not_found","message":"User not found"},"request_id":15}',
    ),
    "bad_route": (
        404,
        '{"ok":false,"error":{"code":"not_found","message":"Route not found"},"request_id":16}',
    ),
    "dup": (
        409,
        '{"ok":false,"error":{"code":"user_exists","message":"User already exists"},"request_id":17}',
    ),
    "config": (
        200,
        '{"ok":true,"data":{"censorship":{"tls_domain":"tls.example.com","tls_domains":["cdn.example.org"],"unknown_sni_action":"drop","mask":false,"tls_emulation":false},"general":{"use_middle_proxy":false}},"revision":"11d18ff5ff7709fe97bfabb37e61c72a7cbbf94a9a6b567be33fa8991c680b49"}',
    ),
    "unauthorized": (
        401,
        '{"ok":false,"error":{"code":"unauthorized","message":"Missing or invalid Authorization header"},"request_id":19}',
    ),
}


def real(key: str, *, status: int | None = None) -> httpx.Response:
    code, body = REAL[key]
    return httpx.Response(status or code, content=body.encode(), headers=JSON_TYPE)


def revision_of(key: str) -> str:
    revision = json.loads(REAL[key][1])["revision"]
    assert isinstance(revision, str)
    return revision


def sent(wire: Wire, index: int = 0) -> dict[str, object]:
    body = wire.body(index)
    assert isinstance(body, dict)
    return body


async def test_the_listing_of_a_node_with_two_tls_domains() -> None:
    wire = Wire(real("users"))
    async with client_for(wire) as client:
        reply = await client.users()
    assert (reply.status, reply.revision) == (200, revision_of("users"))
    (base,) = reply.data
    assert (base.username, base.enabled, base.in_runtime) == ("base", True, True)
    assert base.expiration_rfc3339 is None
    assert len(base.links.tls) == 2
    assert [entry.domain for entry in base.links.tls_domains] == ["cdn.example.org"]
    # every link of a user carries the same secret, with whichever domain is asked for
    fingerprint = secret_fingerprint(BASE_SECRET)
    for domain in (None, "tls.example.com", "cdn.example.org", "elsewhere.example"):
        assert base.observed_secret(domain) == BASE_SECRET
        assert base.observed_secret_fp(domain) == fingerprint
    assert secret_from_links([base.links.tls_domains[0].link]) == BASE_SECRET


async def test_a_create_is_202_and_not_yet_in_the_runtime() -> None:
    wire = Wire(real("create"))
    async with client_for(wire) as client:
        reply = await client.create_user(
            "alice",
            ALICE_SECRET,
            expiration="2026-10-17T20:59:00Z",
            limits=UserLimits(max_tcp_conns=16, max_unique_ips=2, rate_limit_up_bps=1000),
        )
    assert sent(wire) == {
        "username": "alice",
        "secret": ALICE_SECRET,
        "enabled": True,
        "expiration_rfc3339": "2026-10-17T20:59:00Z",
        "max_tcp_conns": 16,
        "rate_limit_up_bps": 1000,
        "max_unique_ips": 2,
    }
    assert (reply.status, reply.runtime_pending, reply.revision) == (
        202,
        True,
        revision_of("create"),
    )
    user = reply.data
    assert (user.username, user.enabled, user.in_runtime) == ("alice", True, False)
    assert user.expires_at == 1792270740
    assert user.expiration_rfc3339 == "2026-10-17T20:59:00+00:00"
    assert (user.max_tcp_conns, user.max_unique_ips) == (16, 2)
    assert (user.rate_limit_up_bps, user.rate_limit_down_bps) == (1000, None)
    assert user.observed_secret_fp("tls.example.com") == secret_fingerprint(ALICE_SECRET)


async def test_reading_patching_and_disabling_a_user_in_the_runtime_is_200() -> None:
    wire = Wire(real("user"), real("patch"), real("disable"))
    async with client_for(wire) as client:
        got = await client.user("alice")
        patched = await client.patch_user("alice", {"expiration_rfc3339": None, "enabled": False})
        disabled = await client.disable_user("alice")
    assert got is not None
    assert (got.status, got.data.in_runtime, got.data.enabled) == (200, True, True)
    assert sent(wire, 1) == {"expiration_rfc3339": None, "enabled": False}
    assert (patched.status, patched.data.enabled, patched.data.expiration_rfc3339) == (
        200,
        False,
        None,
    )
    assert patched.data.expires_at is None
    assert (disabled.status, disabled.data.enabled, disabled.runtime_pending) == (200, False, False)
    assert wire.calls == [
        ("GET", "/v1/users/alice"),
        ("PATCH", "/v1/users/alice"),
        ("POST", "/v1/users/alice/disable"),
    ]


async def test_a_delete_is_202_while_the_runtime_still_holds_the_user() -> None:
    wire = Wire(real("delete"))
    async with client_for(wire) as client:
        reply = await client.delete_user("alice")
    assert reply is not None
    assert (reply.status, reply.runtime_pending) == (202, True)
    assert (reply.data.username, reply.data.in_runtime) == ("alice", True)
    assert reply.revision == revision_of("delete")


async def test_the_real_error_envelopes_map_to_their_classes() -> None:
    wire = Wire(
        real("delete_last"),
        real("dup"),
        real("unauthorized"),
        real("unknown"),
        real("unknown"),
        real("bad_route"),
        real("bad_route"),
    )
    async with client_for(wire) as client:
        with pytest.raises(TelemtConflict) as last:
            await client.delete_user("base")
        with pytest.raises(TelemtConflict) as dup:
            await client.create_user("base", BASE_SECRET)
        with pytest.raises(TelemtAuthError) as unauthorized:
            await client.health()
        with pytest.raises(TelemtNotFound) as unknown:
            await client.patch_user("ghost", {"enabled": False})
        assert await client.user("ghost") is None
        with pytest.raises(TelemtNotFound) as route:
            await client.user("ghost")
        with pytest.raises(TelemtNotFound) as route_on_delete:
            await client.delete_user("ghost")
    assert (last.value.status, last.value.code, last.value.last_user_forbidden) == (
        409,
        "last_user_forbidden",
        True,
    )
    assert (dup.value.status, dup.value.code, dup.value.user_exists) == (409, "user_exists", True)
    assert (unauthorized.value.status, unauthorized.value.code) == (401, "unauthorized")
    assert unknown.value.is_missing_user
    # the scripted 'Route not found' answers: an unknown route is not an absent user
    assert route.value.route
    assert not route.value.is_missing_user
    assert route_on_delete.value.route


async def test_the_status_documents() -> None:
    wire = Wire(
        real("health"),
        real("ready"),
        real("system_info"),
        real("summary"),
        real("posture"),
        real("active_ips"),
        real("config"),
    )
    async with client_for(wire) as client:
        health = await client.health()
        ready = await client.ready()
        info = await client.system_info()
        summary = await client.stats_summary()
        posture = await client.security_posture()
        active = await client.active_ips()
        domains = await client.config_domains()
    assert (health.data.status, health.data.read_only) == ("ok", False)
    assert (ready.data.ready, ready.data.reason, ready.data.healthy_upstreams) == (True, None, 1)
    assert info.data.version == "3.5.11"
    assert info.data.uptime_seconds == 13.0
    assert info.data.config_reload_count == 0
    assert info.data.last_config_reload_epoch_secs is None
    assert info.data.config_hash == info.revision == revision_of("system_info")
    assert info.data.node_epoch == info.data.process_started_at_epoch_secs + 13.0
    assert summary.data.configured_users == 1
    assert summary.data.uptime_seconds == pytest.approx(12.302327291)
    assert summary.data.connections_bad_by_class == ()
    assert posture.data.api_auth_header_enabled is True
    assert posture.data.telemetry_user_enabled is True
    assert active.data.by_user() == {}
    assert domains.data.tls_domain == "tls.example.com"
    assert domains.data.all_domains == ("tls.example.com", "cdn.example.org")
    assert domains.revision == revision_of("config")
    assert wire.auth == [AUTH] * 7


@pytest.mark.parametrize(
    ("stamp", "epoch"),
    [
        ("2026-12-31T20:59:60+00:00", 1798750799),  # a leap second: read as 20:59:59
        ("0000-01-01T00:00:00+00:00", -62167219200),  # year 0: valid for chrono, not for datetime
    ],
)
async def test_an_expiry_python_cannot_represent_does_not_blind_the_node(
    stamp: str, epoch: int
) -> None:
    """Both stamps are accepted by the real telemt (an admin can put them on a node by hand) and
    printed back unchanged. One such user must not make the whole listing, and with it the
    traffic poll of the node, unreadable."""
    document = json.loads(REAL["users"][1])
    document["data"][0]["expiration_rfc3339"] = stamp
    wire = Wire(httpx.Response(200, json=document))
    async with client_for(wire) as client:
        reply = await client.users()
    (user,) = reply.data
    assert user.expiration_rfc3339 == stamp
    assert user.expires_at == epoch
