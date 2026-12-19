"""Unit tests for mtpanel.telemt.models: parsing of the telemt 3.5.11 answers, the secret a node
holds (from its links) and the request payload builders.

The JSON documents below have exactly the field names and order the Rust serializers produce
(``src/api/model/users.rs``, ``model.rs``, ``runtime_zero.rs``); values are made up and the
secrets obviously fake.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from mtpanel.crypto import secret_fingerprint
from mtpanel.telemt.models import (
    PATCH_FIELDS,
    ActiveIps,
    ClassCount,
    DeleteResult,
    Health,
    Ready,
    Reply,
    SecurityPosture,
    StatsSummary,
    SystemInfo,
    TlsDomains,
    UserActiveIps,
    UserInfo,
    UserLimits,
    UserLinks,
    build_create_payload,
    build_patch_payload,
    check_username,
    format_expiration,
    secret_from_links,
)
from mtpanel.timeutil import expiry_ts, parse_telemt_time

PROP = settings(max_examples=300, deadline=None, derandomize=True)

SECRET = "00112233445566778899aabbccddeeff"
OTHER_SECRET = "ffeeddccbbaa99887766554433221100"
DOMAIN = "tls.example.com"
OTHER_DOMAIN = "cdn.example.org"


def tls_link(
    secret: str = SECRET, domain: str = DOMAIN, host: str = "203.0.113.10", port: int = 443
) -> str:
    """A link as telemt builds it (``users/links.rs``)."""
    return f"tg://proxy?server={host}&port={port}&secret=ee{secret}{domain.encode().hex()}"


# One element of GET /v1/users, as serde_json prints UserInfo (field order of the Rust struct).
USER_JSON = (
    '{"username":"alice","enabled":true,"in_runtime":true,"user_ad_tag":null,'
    '"max_tcp_conns":null,"expiration_rfc3339":"2026-10-17T20:59:00+00:00",'
    '"data_quota_bytes":null,"rate_limit_up_bps":null,"rate_limit_down_bps":null,'
    '"max_unique_ips":null,"current_connections":2,"active_unique_ips":1,'
    '"active_unique_ips_list":["203.0.113.5"],"recent_unique_ips":1,'
    '"recent_unique_ips_list":["203.0.113.5"],"total_octets":123456789,'
    '"links":{"classic":[],"secure":[],"tls":["' + tls_link() + '"],"tls_domains":[]}}'
)


def user_json(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(USER_JSON)
    data.update(overrides)
    return data


# ---------------------------------------------------------------------------
# UserInfo
# ---------------------------------------------------------------------------


def test_user_info_parses_what_telemt_sends() -> None:
    user = UserInfo.model_validate(json.loads(USER_JSON))
    assert user.username == "alice"
    assert user.enabled is True
    assert user.in_runtime is True
    assert user.user_ad_tag is None
    assert user.max_tcp_conns is None
    assert user.expiration_rfc3339 == "2026-10-17T20:59:00+00:00"
    assert user.data_quota_bytes is None
    assert user.rate_limit_up_bps is None
    assert user.rate_limit_down_bps is None
    assert user.max_unique_ips is None
    assert user.current_connections == 2
    assert user.active_unique_ips == 1
    assert user.active_unique_ips_list == ("203.0.113.5",)
    assert user.recent_unique_ips == 1
    assert user.recent_unique_ips_list == ("203.0.113.5",)
    assert user.total_octets == 123456789
    assert user.links.tls == (tls_link(),)
    assert user.links.classic == ()


def test_user_info_with_every_optional_field_set() -> None:
    user = UserInfo.model_validate(
        user_json(
            enabled=False,
            in_runtime=False,
            user_ad_tag="0123456789abcdef0123456789abcdef",
            max_tcp_conns=16,
            data_quota_bytes=10_000_000_000,
            rate_limit_up_bps=1000,
            rate_limit_down_bps=2000,
            max_unique_ips=2,
            active_unique_ips=2,
            active_unique_ips_list=["203.0.113.5", "2001:db8::1"],
        )
    )
    assert user.enabled is False
    assert user.in_runtime is False
    assert user.user_ad_tag == "0123456789abcdef0123456789abcdef"
    assert user.max_tcp_conns == 16
    assert user.data_quota_bytes == 10_000_000_000
    assert (user.rate_limit_up_bps, user.rate_limit_down_bps) == (1000, 2000)
    assert user.max_unique_ips == 2
    assert user.active_unique_ips_list == ("203.0.113.5", "2001:db8::1")


def test_expiry_is_exposed_as_epoch_seconds() -> None:
    user = UserInfo.model_validate(json.loads(USER_JSON))
    assert user.expires_at == parse_telemt_time("2026-10-17T20:59:00Z")
    assert user.expires_at == 1792270740
    assert user.expires_at == expiry_ts(datetime(2026, 10, 17).date())


@pytest.mark.parametrize(
    "text", ["2026-10-17T20:59:00+00:00", "2026-10-17T20:59:00Z", "2026-10-17T23:59:00+03:00"]
)
def test_all_spellings_of_one_instant_agree(text: str) -> None:
    assert UserInfo.model_validate(user_json(expiration_rfc3339=text)).expires_at == 1792270740


def test_no_expiry_is_none() -> None:
    user = UserInfo.model_validate(user_json(expiration_rfc3339=None))
    assert user.expiration_rfc3339 is None
    assert user.expires_at is None


@pytest.mark.parametrize(
    "bad", ["", "tomorrow", "2026-10-17", "2026-10-17T20:59:00", "2026-13-01T00:00:00Z", 12345]
)
def test_a_malformed_expiry_fails_the_whole_record(bad: object) -> None:
    with pytest.raises(ValidationError) as caught:
        UserInfo.model_validate(user_json(expiration_rfc3339=bad))
    assert [e["loc"] for e in caught.value.errors()] == [("expiration_rfc3339",)]


@pytest.mark.parametrize(
    "missing",
    [
        "username",
        "enabled",
        "in_runtime",
        "current_connections",
        "active_unique_ips",
        "active_unique_ips_list",
        "total_octets",
    ],
)
def test_a_missing_required_field_is_an_error_not_a_default(missing: str) -> None:
    data = json.loads(USER_JSON)
    del data[missing]
    with pytest.raises(ValidationError) as caught:
        UserInfo.model_validate(data)
    assert [e["loc"] for e in caught.value.errors()] == [(missing,)]


def test_older_telemt_without_optional_fields_still_parses() -> None:
    minimal = {
        "username": "bob",
        "enabled": True,
        "in_runtime": True,
        "current_connections": 0,
        "active_unique_ips": 0,
        "active_unique_ips_list": [],
        "total_octets": 0,
    }
    user = UserInfo.model_validate(minimal)
    assert user.links == UserLinks()
    assert user.expires_at is None
    assert user.recent_unique_ips == 0
    assert user.recent_unique_ips_list == ()
    assert user.observed_secret() is None
    assert user.observed_secret_fp() is None


def test_unknown_fields_are_ignored_for_forward_compatibility() -> None:
    user = UserInfo.model_validate(user_json(brand_new_field={"a": 1}, links_v2=[1, 2]))
    assert user.username == "alice"
    assert not hasattr(user, "brand_new_field")


def test_models_are_frozen() -> None:
    user = UserInfo.model_validate(json.loads(USER_JSON))
    with pytest.raises(ValidationError):
        user.username = "mallory"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        user.links.tls = ()  # type: ignore[misc]
    assert hash(user.links.classic) == hash(())  # tuples: nothing mutable inside


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("enabled", "yes"),
        ("enabled", 1),
        ("enabled", "true"),
        ("in_runtime", None),
        ("current_connections", True),
        ("current_connections", "5"),
        ("current_connections", 5.0),
        ("total_octets", -1),
        ("max_unique_ips", "2"),
        ("max_unique_ips", -1),
        ("max_tcp_conns", True),
        ("current_connections", "many"),
        ("current_connections", -1.5),
        ("total_octets", None),
        ("active_unique_ips_list", "203.0.113.5"),
        ("active_unique_ips_list", ["not-an-ip"]),
        ("active_unique_ips_list", ["203.0.113.5", "203.0.113"]),
        ("recent_unique_ips_list", ["999.1.1.1"]),
        ("links", {"tls": "not-a-list"}),
        ("links", {"tls_domains": [{"domain": "x"}]}),
    ],
)
def test_wrongly_typed_fields_are_rejected(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        UserInfo.model_validate(user_json(**{field: value}))


@pytest.mark.parametrize(
    "ip", ["203.0.113.5", "2001:db8::1", "::1", "::ffff:203.0.113.5", "::ffff:cb00:7105"]
)
def test_ip_strings_are_validated_but_not_normalised(ip: str) -> None:
    user = UserInfo.model_validate(user_json(active_unique_ips_list=[ip]))
    assert user.active_unique_ips_list == (ip,)


def test_validation_error_summary_never_contains_the_input() -> None:
    bad = SECRET + "-not-a-number"
    with pytest.raises(ValidationError) as caught:
        UserInfo.model_validate(user_json(total_octets=bad))
    errors = caught.value.errors(include_input=False, include_url=False, include_context=False)
    assert SECRET not in json.dumps(errors, default=str)


def test_repr_and_str_keep_the_links_out() -> None:
    user = UserInfo.model_validate(json.loads(USER_JSON))
    for text in (repr(user), str(user), repr(user.links), repr(UserLinks(classic=(SECRET,)))):
        assert SECRET not in text
        assert "tg://" not in text
    assert "alice" in repr(user)


def test_repr_hides_the_links_of_extra_domains_too() -> None:
    links = UserLinks.model_validate(
        {
            "tls": [tls_link()],
            "tls_domains": [{"domain": OTHER_DOMAIN, "link": tls_link(domain=OTHER_DOMAIN)}],
        }
    )
    assert SECRET not in repr(links)
    assert OTHER_DOMAIN in links.tls_domains[0].domain
    assert SECRET not in repr(links.tls_domains[0])


# ---------------------------------------------------------------------------
# the secret a node holds
# ---------------------------------------------------------------------------


def test_observed_secret_and_fingerprint_of_a_user() -> None:
    user = UserInfo.model_validate(json.loads(USER_JSON))
    assert user.observed_secret() == SECRET
    assert user.observed_secret(DOMAIN) == SECRET
    assert user.observed_secret_fp() == secret_fingerprint(SECRET)
    assert user.observed_secret_fp(DOMAIN) == secret_fingerprint(SECRET)
    assert user.observed_secret_fp() != secret_fingerprint(OTHER_SECRET)


def test_observed_secret_unknown_when_tls_links_are_empty() -> None:
    user = UserInfo.model_validate(user_json(links={"classic": [], "secure": [], "tls": []}))
    assert user.observed_secret() is None
    assert user.observed_secret_fp() is None


def test_classic_and_secure_links_are_not_used() -> None:
    links = UserLinks.model_validate(
        {
            "classic": [f"tg://proxy?server=1.2.3.4&port=443&secret={SECRET}"],
            "secure": [f"tg://proxy?server=1.2.3.4&port=443&secret=dd{SECRET}"],
        }
    )
    assert secret_from_links(links) is None


SECRET_FROM_LINKS_CASES: list[tuple[str, list[str], str | None, str | None]] = [
    ("single link", [tls_link()], None, SECRET),
    ("single link, matching domain", [tls_link()], DOMAIN, SECRET),
    ("uppercase secret is lowercased", [tls_link(SECRET.upper())], None, SECRET),
    ("two hosts, same secret", [tls_link(host="1.1.1.1"), tls_link(host="2.2.2.2")], None, SECRET),
    ("ipv6 host", [tls_link(host="[2001:db8::1]")], None, SECRET),
    (
        "two domains, same secret",
        [tls_link(), tls_link(domain=OTHER_DOMAIN)],
        None,
        SECRET,
    ),
    ("domain filter falls back to other domains", [tls_link(domain=OTHER_DOMAIN)], DOMAIN, SECRET),
    (
        "exact domain wins over disagreeing others",
        [tls_link(OTHER_SECRET, OTHER_DOMAIN), tls_link(SECRET, DOMAIN)],
        DOMAIN,
        SECRET,
    ),
    (
        "disagreement without a domain filter is unknown",
        [tls_link(OTHER_SECRET, OTHER_DOMAIN), tls_link(SECRET, DOMAIN)],
        None,
        None,
    ),
    (
        "disagreement among the exact matches is unknown",
        [tls_link(OTHER_SECRET, DOMAIN, host="1.1.1.1"), tls_link(SECRET, DOMAIN, host="2.2.2.2")],
        DOMAIN,
        None,
    ),
    (
        "disagreement among the fallback links is unknown",
        [tls_link(OTHER_SECRET, OTHER_DOMAIN), tls_link(SECRET, "x.example.net")],
        DOMAIN,
        None,
    ),
    ("a bad link next to a good one is skipped", ["not a link", tls_link()], None, SECRET),
    ("empty", [], None, None),
    ("empty domain means no filter", [tls_link()], "", SECRET),
    ("no secret parameter", ["tg://proxy?server=1.2.3.4&port=443"], None, None),
    (
        "two secret parameters",
        [f"tg://proxy?secret=ee{SECRET}aa&secret=ee{OTHER_SECRET}aa"],
        None,
        None,
    ),
    ("dd link", [f"tg://proxy?server=1.2.3.4&port=443&secret=dd{SECRET}"], None, None),
    ("plain link", [f"tg://proxy?server=1.2.3.4&port=443&secret={SECRET}"], None, None),
    ("ee without a domain", [f"tg://proxy?server=1.2.3.4&port=443&secret=ee{SECRET}"], None, None),
    (
        "odd-length domain hex",
        [f"tg://proxy?server=1.2.3.4&port=443&secret=ee{SECRET}abc"],
        None,
        None,
    ),
    (
        "non-hex domain bytes",
        [f"tg://proxy?server=1.2.3.4&port=443&secret=ee{SECRET}zz"],
        None,
        None,
    ),
    (
        "short secret",
        [f"tg://proxy?server=1.2.3.4&port=443&secret=ee{SECRET[:-2]}aa"],
        None,
        None,
    ),
    (
        "uppercase ee prefix is not what telemt emits",
        [f"tg://proxy?server=1.2.3.4&port=443&secret=EE{SECRET}6162"],
        None,
        None,
    ),
    (
        "https t.me link is not a telemt link",
        [f"https://t.me/proxy?server=1.2.3.4&port=443&secret=ee{SECRET}6162"],
        None,
        None,
    ),
    (
        "another tg host",
        [f"tg://socks?server=1.2.3.4&port=443&secret=ee{SECRET}6162"],
        None,
        None,
    ),
    (
        "tg:proxy without slashes",
        [f"tg:proxy?server=1.2.3.4&port=443&secret=ee{SECRET}6162"],
        None,
        SECRET,
    ),
    ("uppercase host name", [f"tg://PROXY?secret=ee{SECRET}6162"], None, SECRET),
    ("trailing slash", [f"tg://proxy/?secret=ee{SECRET}6162"], None, SECRET),
]


@pytest.mark.parametrize(
    ("links", "tls_domain", "expected"),
    [case[1:] for case in SECRET_FROM_LINKS_CASES],
    ids=[case[0] for case in SECRET_FROM_LINKS_CASES],
)
def test_secret_from_links(links: list[str], tls_domain: str | None, expected: str | None) -> None:
    assert secret_from_links(links, tls_domain) == expected
    assert secret_from_links(UserLinks(tls=tuple(links)), tls_domain) == expected


def test_secret_from_links_reads_the_extra_domain_links_too() -> None:
    links = UserLinks.model_validate(
        {"tls_domains": [{"domain": OTHER_DOMAIN, "link": tls_link(domain=OTHER_DOMAIN)}]}
    )
    assert secret_from_links(links) == SECRET
    assert secret_from_links(links, OTHER_DOMAIN) == SECRET


def test_extra_domain_link_is_matched_by_its_domain_first() -> None:
    links = UserLinks.model_validate(
        {
            "tls": [tls_link(OTHER_SECRET, DOMAIN)],
            "tls_domains": [{"domain": OTHER_DOMAIN, "link": tls_link(SECRET, OTHER_DOMAIN)}],
        }
    )
    assert secret_from_links(links, OTHER_DOMAIN) == SECRET
    assert secret_from_links(links, DOMAIN) == OTHER_SECRET
    assert secret_from_links(links) is None  # they disagree


def test_a_link_with_too_many_query_fields_is_ignored() -> None:
    noise = "&".join(f"k{i}=v" for i in range(40))
    assert secret_from_links([f"tg://proxy?{noise}&secret=ee{SECRET}6162"]) is None


@PROP
@given(
    secret=st.text(alphabet="0123456789abcdef", min_size=32, max_size=32),
    domain=st.from_regex(r"[a-z][a-z0-9-]{0,20}(\.[a-z]{2,6}){1,2}", fullmatch=True),
    port=st.integers(min_value=1, max_value=65535),
)
def test_the_secret_roundtrips_through_a_telemt_link(secret: str, domain: str, port: int) -> None:
    link = tls_link(secret, domain, port=port)
    assert secret_from_links([link]) == secret
    assert secret_from_links([link], domain) == secret
    assert secret_from_links([link.replace(secret, secret.upper())], domain) == secret


# ---------------------------------------------------------------------------
# other answers
# ---------------------------------------------------------------------------


def test_ready_answers() -> None:
    ready = Ready.model_validate(
        json.loads(
            '{"ready":true,"status":"ready","admission_open":true,'
            '"healthy_upstreams":1,"total_upstreams":1}'
        )
    )
    assert (ready.ready, ready.status, ready.reason) == (True, "ready", None)
    assert (ready.admission_open, ready.healthy_upstreams, ready.total_upstreams) == (True, 1, 1)
    not_ready = Ready.model_validate(
        json.loads(
            '{"ready":false,"status":"not_ready","reason":"no_healthy_upstreams",'
            '"admission_open":true,"healthy_upstreams":0,"total_upstreams":2}'
        )
    )
    assert not_ready.ready is False
    assert not_ready.reason == "no_healthy_upstreams"
    assert (not_ready.healthy_upstreams, not_ready.total_upstreams) == (0, 2)


def test_health() -> None:
    health = Health.model_validate(json.loads('{"status":"ok","read_only":false}'))
    assert (health.status, health.read_only) == ("ok", False)
    assert Health.model_validate({"status": "ok", "read_only": True}).read_only is True


SYSTEM_INFO_JSON = (
    '{"version":"3.5.11","target_arch":"x86_64","target_os":"linux","build_profile":"release",'
    '"git_commit":"94f4f7d","build_time_utc":"2026-10-01T10:00:00Z","rustc_version":"1.90.0",'
    '"process_started_at_epoch_secs":1790000000,"uptime_seconds":3600.0,'
    '"config_path":"/etc/telemt/telemt.toml","config_hash":"ab12","config_reload_count":4,'
    '"last_config_reload_epoch_secs":1790003000}'
)


def test_system_info_with_every_field() -> None:
    info = SystemInfo.model_validate(json.loads(SYSTEM_INFO_JSON))
    assert info.version == "3.5.11"
    assert info.target_arch == "x86_64"
    assert info.target_os == "linux"
    assert info.build_profile == "release"
    assert info.git_commit == "94f4f7d"
    assert info.build_time_utc == "2026-10-01T10:00:00Z"
    assert info.rustc_version == "1.90.0"
    assert info.process_started_at_epoch_secs == 1790000000
    assert info.uptime_seconds == 3600.0
    assert info.config_path == "/etc/telemt/telemt.toml"
    assert info.config_hash == "ab12"
    assert info.config_reload_count == 4
    assert info.last_config_reload_epoch_secs == 1790003000


def test_system_info_without_the_optional_fields() -> None:
    data = json.loads(SYSTEM_INFO_JSON)
    for key in ("git_commit", "build_time_utc", "rustc_version", "last_config_reload_epoch_secs"):
        del data[key]
    info = SystemInfo.model_validate(data)
    assert info.git_commit is None
    assert info.build_time_utc is None
    assert info.rustc_version is None
    assert info.last_config_reload_epoch_secs is None


@pytest.mark.parametrize(
    "missing",
    ["version", "process_started_at_epoch_secs", "uptime_seconds", "config_reload_count"],
)
def test_system_info_requires_what_the_pollers_use(missing: str) -> None:
    data = json.loads(SYSTEM_INFO_JSON)
    del data[missing]
    with pytest.raises(ValidationError):
        SystemInfo.model_validate(data)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("uptime_seconds", "3600"),
        ("uptime_seconds", True),
        ("uptime_seconds", -1.0),
        ("uptime_seconds", float("nan")),
        ("uptime_seconds", float("inf")),
        ("process_started_at_epoch_secs", 1.5),
        ("process_started_at_epoch_secs", "1790000000"),
        ("config_reload_count", -1),
        ("last_config_reload_epoch_secs", "x"),
    ],
)
def test_system_info_scalars_are_strict(field: str, value: object) -> None:
    data = json.loads(SYSTEM_INFO_JSON)
    data[field] = value
    with pytest.raises(ValidationError):
        SystemInfo.model_validate(data)


def test_system_info_accepts_an_integer_uptime() -> None:
    data = json.loads(SYSTEM_INFO_JSON)
    data["uptime_seconds"] = 3600
    assert SystemInfo.model_validate(data).uptime_seconds == 3600.0


def test_node_clock_and_skew() -> None:
    info = SystemInfo.model_validate(json.loads(SYSTEM_INFO_JSON))
    assert info.node_epoch == 1790003600.0
    assert info.clock_skew(1790003600) == 0.0
    assert info.clock_skew(1790003590) == 10.0  # the node is ahead of the panel
    assert info.clock_skew(1790003700) == -100.0  # the node is behind


def test_stats_summary_with_the_class_keyword_field() -> None:
    summary = StatsSummary.model_validate(
        json.loads(
            '{"uptime_seconds":12.0,"connections_total":10,"connections_bad_total":3,'
            '"connections_bad_by_class":[{"class":"tls_handshake","total":2},'
            '{"class":"other","total":1}],'
            '"handshake_failures_by_class":[{"class":"bad_secret","total":5}],'
            '"handshake_timeouts_total":7,"configured_users":42}'
        )
    )
    assert summary.uptime_seconds == 12.0
    assert summary.connections_total == 10
    assert summary.connections_bad_total == 3
    assert summary.handshake_timeouts_total == 7
    assert summary.configured_users == 42
    assert [(c.klass, c.total) for c in summary.connections_bad_by_class] == [
        ("tls_handshake", 2),
        ("other", 1),
    ]
    assert [(c.klass, c.total) for c in summary.handshake_failures_by_class] == [("bad_secret", 5)]
    assert ClassCount(klass="x", total=1).klass == "x"  # also constructible by field name


def test_stats_summary_without_the_class_lists() -> None:
    summary = StatsSummary.model_validate(
        {
            "uptime_seconds": 1,
            "connections_total": 0,
            "connections_bad_total": 0,
            "handshake_timeouts_total": 0,
            "configured_users": 0,
        }
    )
    assert summary.connections_bad_by_class == ()
    assert summary.handshake_failures_by_class == ()


def test_security_posture() -> None:
    posture = SecurityPosture.model_validate(
        json.loads(
            '{"api_read_only":false,"api_whitelist_enabled":true,"api_whitelist_entries":2,'
            '"api_auth_header_enabled":true,"proxy_protocol_enabled":false,"log_level":"normal",'
            '"telemetry_core_enabled":true,"telemetry_user_enabled":true,'
            '"telemetry_me_level":"normal"}'
        )
    )
    assert posture.api_read_only is False
    assert posture.api_whitelist_enabled is True
    assert posture.api_whitelist_entries == 2
    assert posture.api_auth_header_enabled is True
    assert posture.proxy_protocol_enabled is False
    assert posture.log_level == "normal"
    assert posture.telemetry_core_enabled is True
    assert posture.telemetry_user_enabled is True
    assert posture.telemetry_me_level == "normal"


@pytest.mark.parametrize(
    ("primary", "extra", "expected"),
    [
        ("a.example", (), ("a.example",)),
        ("a.example", ("b.example", "c.example"), ("a.example", "b.example", "c.example")),
        ("a.example", ("a.example", "b.example", "b.example"), ("a.example", "b.example")),
        ("", ("b.example",), ("b.example",)),
        ("a.example", ("", "b.example"), ("a.example", "b.example")),
        ("", (), ()),
    ],
)
def test_all_domains_follows_the_order_telemt_builds_links_in(
    primary: str, extra: tuple[str, ...], expected: tuple[str, ...]
) -> None:
    domains = TlsDomains(tls_domain=primary, tls_domains=extra)
    assert domains.all_domains == expected


def test_tls_domains_parse_ignores_the_rest_of_the_censorship_table() -> None:
    domains = TlsDomains.model_validate(
        {"tls_domain": "a.example", "tls_domains": ["b.example"], "mask": True, "mask_port": 443}
    )
    assert domains.tls_domain == "a.example"
    assert domains.tls_domains == ("b.example",)


def test_active_ips_merge_and_lookup() -> None:
    raw = json.loads(
        '[{"username":"alice","active_ips":["203.0.113.5","2001:db8::1"]},'
        '{"username":"bob","active_ips":["198.51.100.7"]}]'
    )
    data = ActiveIps.model_validate({"users": raw})
    assert data.by_user() == {
        "alice": ("203.0.113.5", "2001:db8::1"),
        "bob": ("198.51.100.7",),
    }


def test_active_ips_repeated_user_is_a_union_that_keeps_order() -> None:
    data = ActiveIps(
        users=(
            UserActiveIps(username="alice", active_ips=("1.1.1.1", "2.2.2.2")),
            UserActiveIps(username="bob", active_ips=("3.3.3.3",)),
            UserActiveIps(username="alice", active_ips=("2.2.2.2", "4.4.4.4")),
        )
    )
    assert data.by_user() == {"alice": ("1.1.1.1", "2.2.2.2", "4.4.4.4"), "bob": ("3.3.3.3",)}
    assert ActiveIps().by_user() == {}


def test_delete_result() -> None:
    result = DeleteResult.model_validate(json.loads('{"username":"alice","in_runtime":true}'))
    assert (result.username, result.in_runtime) == ("alice", True)


@pytest.mark.parametrize(
    ("status", "pending"), [(200, False), (201, False), (202, True), (503, False), (404, False)]
)
def test_reply_runtime_pending_is_http_202(status: int, pending: bool) -> None:
    reply = Reply(data=1, revision="r", status=status)
    assert reply.runtime_pending is pending
    assert reply.auth_slot == "current"


def test_reply_is_frozen() -> None:
    reply = Reply(data=1, revision="r", status=200)
    with pytest.raises(AttributeError):
        reply.status = 202  # type: ignore[misc]


# ---------------------------------------------------------------------------
# request payloads
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["alice", "a", "A_b-c.d", "x" * 64, "0", "-", "_", "a.b"])
def test_check_username_accepts_telemt_names(name: str) -> None:
    assert check_username(name) == name


@pytest.mark.parametrize(
    "name",
    ["", "x" * 65, ".", "..", "a b", "a/b", "../x", "a\n", "é", "a%2Fb", "a?b", "a#b", "a;b"],
)
def test_check_username_rejects_what_cannot_be_a_path_segment(name: str) -> None:
    with pytest.raises(ValueError, match="user name"):
        check_username(name)


def test_check_username_error_does_not_echo_the_name() -> None:
    with pytest.raises(ValueError, match="user name") as caught:
        check_username("sneaky/" + SECRET)
    assert SECRET not in str(caught.value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        (0, "1970-01-01T00:00:00Z"),
        (1792270740, "2026-10-17T20:59:00Z"),
        (datetime(2026, 10, 17, 20, 59, tzinfo=UTC), "2026-10-17T20:59:00Z"),
        (datetime(2026, 10, 17, 20, 59), "2026-10-17T20:59:00Z"),  # naive = UTC
        (
            datetime(2026, 10, 17, 23, 59, tzinfo=timezone(timedelta(hours=3))),
            "2026-10-17T20:59:00Z",
        ),
        ("2026-10-17T20:59:00+00:00", "2026-10-17T20:59:00Z"),
        ("2026-10-17T23:59:00+03:00", "2026-10-17T20:59:00Z"),
        ("2026-10-17T20:59:00Z", "2026-10-17T20:59:00Z"),
        ("2026-10-17T20:59:00.750Z", "2026-10-17T20:59:00Z"),
    ],
)
def test_format_expiration(value: Any, expected: str | None) -> None:
    assert format_expiration(value) == expected


@pytest.mark.parametrize("value", [True, False, 1.5, b"2026", [1], "tomorrow", "2026-10-17"])
def test_format_expiration_rejects_the_rest(value: object) -> None:
    with pytest.raises(ValueError, match=r"expiration|RFC 3339"):
        format_expiration(value)  # type: ignore[arg-type]


def test_create_payload_minimal() -> None:
    assert build_create_payload("alice", SECRET) == {
        "username": "alice",
        "secret": SECRET,
        "enabled": True,
    }


def test_create_payload_full() -> None:
    payload = build_create_payload(
        "alice",
        SECRET,
        enabled=False,
        expiration=1792270740,
        limits=UserLimits(
            user_ad_tag="0123456789abcdef0123456789abcdef",
            max_tcp_conns=16,
            data_quota_bytes=1000,
            rate_limit_up_bps=1,
            rate_limit_down_bps=2,
            max_unique_ips=2,
        ),
    )
    assert payload == {
        "username": "alice",
        "secret": SECRET,
        "enabled": False,
        "expiration_rfc3339": "2026-10-17T20:59:00Z",
        "user_ad_tag": "0123456789abcdef0123456789abcdef",
        "max_tcp_conns": 16,
        "data_quota_bytes": 1000,
        "rate_limit_up_bps": 1,
        "rate_limit_down_bps": 2,
        "max_unique_ips": 2,
    }


def test_create_payload_sends_zero_limits_and_omits_none() -> None:
    payload = build_create_payload("alice", SECRET, limits=UserLimits(max_unique_ips=0))
    assert payload["max_unique_ips"] == 0
    assert "max_tcp_conns" not in payload
    assert "expiration_rfc3339" not in payload
    assert build_create_payload("a", SECRET, limits=UserLimits()) == {
        "username": "a",
        "secret": SECRET,
        "enabled": True,
    }


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"username": "a b"}, "user name"),
        ({"username": ".."}, "user name"),
        ({"secret": "short"}, "secret"),
        ({"secret": SECRET + "0"}, "secret"),
        ({"secret": "z" * 32}, "secret"),
        ({"secret": SECRET + "\n"}, "secret"),
        ({"enabled": 1}, "enabled"),
        ({"enabled": None}, "enabled"),
        ({"expiration": "soon"}, "RFC 3339|expiration"),
        ({"expiration": True}, "expiration"),
        ({"limits": UserLimits(max_tcp_conns=-1)}, "max_tcp_conns"),
        ({"limits": UserLimits(max_unique_ips=True)}, "max_unique_ips"),
        ({"limits": UserLimits(data_quota_bytes=2**64)}, "data_quota_bytes"),
        ({"limits": UserLimits(user_ad_tag="xyz")}, "user_ad_tag"),
    ],
)
def test_create_payload_rejects_bad_input(kwargs: dict[str, Any], match: str) -> None:
    args: dict[str, Any] = {"username": "alice", "secret": SECRET}
    args.update(kwargs)
    with pytest.raises(ValueError, match=match):
        build_create_payload(**args)


def test_create_payload_errors_never_echo_the_secret() -> None:
    bad = SECRET[:-1] + "g"
    with pytest.raises(ValueError, match="secret") as caught:
        build_create_payload("alice", bad)
    assert bad not in str(caught.value)
    assert SECRET[:20] not in str(caught.value)


def test_user_limits_accepts_the_u64_boundary() -> None:
    assert UserLimits(data_quota_bytes=2**64 - 1).to_payload() == {"data_quota_bytes": 2**64 - 1}
    assert UserLimits(max_tcp_conns=0).to_payload() == {"max_tcp_conns": 0}


def test_patch_fields_are_exactly_the_rust_patch_request() -> None:
    assert set(PATCH_FIELDS) == {
        "secret",
        "user_ad_tag",
        "max_tcp_conns",
        "expiration_rfc3339",
        "data_quota_bytes",
        "rate_limit_up_bps",
        "rate_limit_down_bps",
        "max_unique_ips",
        "enabled",
    }


@pytest.mark.parametrize(
    ("patch", "expected"),
    [
        ({}, {}),
        ({"enabled": False}, {"enabled": False}),
        ({"enabled": True}, {"enabled": True}),
        ({"enabled": None}, {"enabled": None}),
        ({"secret": SECRET}, {"secret": SECRET}),
        ({"secret": None}, {"secret": None}),
        ({"user_ad_tag": None}, {"user_ad_tag": None}),
        ({"max_tcp_conns": 0}, {"max_tcp_conns": 0}),
        (
            {"max_unique_ips": None, "max_tcp_conns": None},
            {"max_unique_ips": None, "max_tcp_conns": None},
        ),
        (
            {"rate_limit_up_bps": 5, "rate_limit_down_bps": None},
            {"rate_limit_up_bps": 5, "rate_limit_down_bps": None},
        ),
        ({"expiration_rfc3339": None}, {"expiration_rfc3339": None}),
        ({"expiration_rfc3339": 1792270740}, {"expiration_rfc3339": "2026-10-17T20:59:00Z"}),
        (
            {"expiration_rfc3339": "2026-10-17T23:59:00+03:00"},
            {"expiration_rfc3339": "2026-10-17T20:59:00Z"},
        ),
        (
            {"expiration_rfc3339": datetime(2026, 10, 17, 20, 59, tzinfo=UTC)},
            {"expiration_rfc3339": "2026-10-17T20:59:00Z"},
        ),
        ({"data_quota_bytes": 2**64 - 1}, {"data_quota_bytes": 2**64 - 1}),
    ],
)
def test_patch_payload(patch: dict[str, object], expected: dict[str, object]) -> None:
    assert build_patch_payload(patch) == expected


@pytest.mark.parametrize(
    ("patch", "match"),
    [
        ({"username": "x"}, "unknown patch field"),
        ({"Enabled": True}, "unknown patch field"),
        ({"in_runtime": True}, "unknown patch field"),
        ({"enabled": 1}, "enabled"),
        ({"enabled": "false"}, "enabled"),
        ({"secret": "short"}, "secret"),
        ({"secret": 123}, "secret"),
        ({"user_ad_tag": "nothex" * 6}, "user_ad_tag"),
        ({"max_tcp_conns": -1}, "max_tcp_conns"),
        ({"max_tcp_conns": True}, "max_tcp_conns"),
        ({"max_unique_ips": 1.0}, "max_unique_ips"),
        ({"max_unique_ips": "2"}, "max_unique_ips"),
        ({"data_quota_bytes": 2**64}, "data_quota_bytes"),
        ({"rate_limit_up_bps": -5}, "rate_limit_up_bps"),
        ({"expiration_rfc3339": 1.5}, "expiration_rfc3339"),
        ({"expiration_rfc3339": "soon"}, "RFC 3339"),
        ({"expiration_rfc3339": True}, "expiration"),
    ],
)
def test_patch_payload_rejects_bad_input(patch: dict[str, object], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        build_patch_payload(patch)


def test_patch_payload_rejects_even_when_a_valid_key_comes_first() -> None:
    with pytest.raises(ValueError, match="unknown patch field"):
        build_patch_payload({"enabled": False, "typo": 1})


def test_patch_payload_errors_never_echo_the_secret() -> None:
    bad = SECRET[:-1] + "g"
    with pytest.raises(ValueError, match="secret") as caught:
        build_patch_payload({"secret": bad})
    assert bad not in str(caught.value)


def test_patch_payload_does_not_mutate_its_input() -> None:
    patch: dict[str, object] = {"expiration_rfc3339": 1792270740, "enabled": None}
    build_patch_payload(patch)
    assert patch == {"expiration_rfc3339": 1792270740, "enabled": None}
