"""Hostile values never inject TOML: the output is either refused or parses to the input."""

from __future__ import annotations

import string

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.desired import Limits, Present
from mtpanel.domain.node_render import (
    AccessUser,
    RenderError,
    render_access_toml,
    render_node_config,
    toml_string,
    verify_pair,
)
from tests.unit.test_node_render_support import (
    API_AUTH,
    HUB,
    SECRET_A,
    FakeMirror,
    FakeNode,
    parse,
)

PROP = settings(max_examples=200, deadline=None, derandomize=True)

# Everything that matters to TOML, plus unicode, controls and length.
NASTY = st.one_of(
    st.text(max_size=80),
    st.text(alphabet="\"\\]\n\r\t[=#.,{}' \x00\x7f", max_size=40),
    st.text(alphabet=string.ascii_lowercase + '"\\\n]=#', max_size=60),
    st.sampled_from(
        [
            'x"\nevil = 1',
            'x"] \n[access.users]\n"h" = "y',
            "\u202e\u2028\u2029",
            'a.example.com", "0.0.0.0/0',
            'include = "/etc/passwd"',
            "\ud7ff\U0010ffff",
            "a" * 5000,
        ]
    ),
)

DOMAIN_PARTS = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?", fullmatch=True)
DOMAINS = st.builds(
    lambda a, b: f"{a}.{b}", DOMAIN_PARTS, st.from_regex(r"[a-z]{2,6}", fullmatch=True)
)


def _check_root(node: FakeNode, mirrors: list[FakeMirror], api_auth: str) -> None:
    try:
        cfg = render_node_config(node, mirrors, HUB, api_auth)
    except RenderError:
        return
    doc = parse(cfg.root_toml)
    assert doc["include"] == "access/access.toml"
    assert set(doc) == {"include", "general", "server", "censorship"}
    assert doc["server"]["api"]["auth_header"] == api_auth
    assert doc["censorship"]["tls_domain"] == node.tls_domain
    assert doc["server"].get("client_mss") == (node.client_mss or None)
    assert doc["server"]["port"] == node.listen_port
    assert cfg.root_toml.count("\n[server.api]\n") == 1
    assert [ln for ln in cfg.root_toml.split("\n") if ln.strip().startswith("include")] == [
        'include = "access/access.toml"'
    ]


@PROP
@given(NASTY)
def test_hostile_tls_domain(value: str) -> None:
    _check_root(FakeNode(tls_domain=value), [], API_AUTH)


@PROP
@given(NASTY)
def test_hostile_client_mss(value: str) -> None:
    _check_root(FakeNode(client_mss=value), [], API_AUTH)


@PROP
@given(NASTY)
def test_hostile_api_auth(value: str) -> None:
    _check_root(FakeNode(), [], value)


@PROP
@given(NASTY)
def test_hostile_public_ipv4(value: str) -> None:
    try:
        cfg = render_node_config(FakeNode(public_ipv4=value), [], HUB, API_AUTH)
    except RenderError:
        return
    assert parse(cfg.root_toml)["server"]["listeners"][0]["announce"] == value


@PROP
@given(NASTY, NASTY)
def test_hostile_mirror(source: str, domain: str) -> None:
    mirror = FakeMirror(mirror_source_ip=source, tls_domain=domain)
    try:
        cfg = render_node_config(FakeNode(), [mirror], HUB, API_AUTH)
    except RenderError:
        return
    doc = parse(cfg.root_toml)
    assert doc["censorship"]["tls_domains"] == [domain]
    cidrs = doc["server"]["proxy_protocol_trusted_cidrs"]
    assert len(cidrs) == 1
    assert cidrs[0].endswith(("/32", "/128"))
    assert len(doc["server"]["listeners"]) == 2


@PROP
@given(NASTY)
def test_hostile_hub_ip(value: str) -> None:
    try:
        cfg = render_node_config(FakeNode(), [], value, API_AUTH)
    except RenderError:
        return
    whitelist = parse(cfg.root_toml)["server"]["api"]["whitelist"]
    assert len(whitelist) == 2
    assert whitelist[0].endswith(("/32", "/128"))


@PROP
@given(
    st.integers(-5, 70000),
    st.integers(-5, 70000),
    st.integers(-5, 70000),
    st.integers(-5, 2**32),
    st.booleans(),
)
def test_numbers(listen: int, api: int, mirror_port: int, conns: int, mirrors: bool) -> None:
    node = FakeNode(
        listen_port=listen,
        api_port=api,
        mirror_listen_port=mirror_port,
        max_connections=conns,
    )
    try:
        cfg = render_node_config(node, [FakeMirror()] if mirrors else [], HUB, API_AUTH)
    except RenderError:
        return
    doc = parse(cfg.root_toml)
    assert doc["server"]["port"] == listen
    assert doc["server"]["max_connections"] == conns
    assert doc["server"]["api"]["listen"] == f"0.0.0.0:{api}"
    ports = [listen, api] + ([mirror_port] if mirrors else [])
    assert len(set(ports)) == len(ports)
    assert all(1 <= p <= 65535 for p in ports)


@PROP
@given(
    DOMAINS,
    DOMAINS,
    st.lists(st.ip_addresses(), max_size=4),
    st.one_of(st.none(), st.integers(100, 9999)),
)
def test_valid_values_always_render_and_round_trip(
    tls: str, mirror_domain: str, ips: list[object], mss: int | None
) -> None:
    mirrors = [FakeMirror(str(ip), mirror_domain) for ip in ips if _usable(ip)]
    node = FakeNode(tls_domain=tls, client_mss=None if mss is None else str(mss))
    cfg = render_node_config(node, mirrors, HUB, API_AUTH)
    doc = parse(cfg.root_toml)
    assert doc["censorship"]["tls_domain"] == tls
    assert len(doc["server"]["listeners"]) == (2 if mirrors else 1)
    assert len(doc["server"]["proxy_protocol_trusted_cidrs"]) == len(
        {str(getattr(ip, "ipv4_mapped", None) or ip) for ip in ips if _usable(ip)}
    )


def _usable(ip: object) -> bool:
    return not (
        getattr(ip, "is_unspecified", True)
        or getattr(ip, "is_multicast", True)
        or getattr(ip, "is_loopback", True)
        or "%" in str(ip)
    )


@PROP
@given(st.text())
def test_toml_string_round_trips_every_string(value: str) -> None:
    try:
        literal = toml_string(value)
    except RenderError:
        assert any(0xD800 <= ord(c) <= 0xDFFF for c in value)
        return
    assert parse(f"k = {literal}\n") == {"k": value}


# --------------------------------------------------------------------------- access file


USERNAMES = st.from_regex(r"[A-Za-z0-9_.-]{1,64}", fullmatch=True)
SECRETS = st.from_regex(r"[0-9a-f]{32}", fullmatch=True)
U63 = st.one_of(st.none(), st.integers(0, 2**63 - 1))


@st.composite
def _users(draw: st.DrawFn) -> list[AccessUser]:
    names = draw(st.lists(USERNAMES, unique=True, max_size=8))
    names = [n for n in names if n != "include"]
    out = []
    for i, name in enumerate(names, start=1):
        state = Present(
            secret=draw(SECRETS),
            enabled=draw(st.booleans()),
            expiration=draw(st.one_of(st.none(), st.integers(0, 4_000_000_000))),
            limits=Limits(
                user_ad_tag=draw(st.one_of(st.none(), SECRETS)),
                max_tcp_conns=draw(U63),
                data_quota_bytes=draw(U63),
                rate_limit_up_bps=draw(U63),
                rate_limit_down_bps=draw(U63),
                max_unique_ips=draw(U63),
            ),
        )
        out.append(AccessUser(i, name, draw(st.integers(0, 10**9)), state))
    return out


@PROP
@given(_users())
def test_access_round_trip(users: list[AccessUser]) -> None:
    out = render_access_toml(users)
    doc = parse(out.text)["access"]
    assert len(doc) == 8
    assert doc["users"] == {
        u.username: u.state.secret for u in users if isinstance(u.state, Present)
    }
    assert {
        u.username for u in users if isinstance(u.state, Present) and not u.state.enabled
    } == set(doc["user_enabled"])
    assert dict(out.rev_map) == {u.user_id: u.rev for u in users}
    assert render_access_toml(list(reversed(users))) == out
    verify_pair(render_node_config(FakeNode(), [], HUB, API_AUTH).root_toml, out.text)


@PROP
@given(NASTY)
def test_hostile_user_names(name: str) -> None:
    error = ""
    try:
        out = render_access_toml([AccessUser(1, name, 1, Present(SECRET_A, True, None, Limits()))])
    except RenderError as exc:
        error = str(exc)
    if error:
        assert SECRET_A not in error
        return
    assert parse(out.text)["access"]["users"] == {name: SECRET_A}
    assert name != "include"


def test_the_property_module_really_exercises_both_outcomes() -> None:
    """Guard against vacuous properties: some hostile values must pass, some must be refused."""
    with pytest.raises(RenderError):
        render_node_config(FakeNode(tls_domain='a.b"\nx = 1'), [], HUB, API_AUTH)
    assert render_node_config(FakeNode(tls_domain="a.example.com"), [], HUB, API_AUTH)
