"""The root ``telemt.toml`` renderer (design 10.3)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, cast

import pytest

from mtpanel.domain.node_render import (
    INCLUDE_LINE,
    RenderedConfig,
    RenderError,
    load_template,
    render_node_config,
    toml_string,
)
from tests.unit.test_node_render_support import (
    API_AUTH,
    HUB,
    FakeMirror,
    FakeNode,
    parse,
)

TEMPLATE_PATH = Path(__file__).resolve().parents[2] / "deploy" / "node" / "telemt.toml.j2"


def render(
    node: FakeNode | None = None, mirrors: list[FakeMirror] | None = None, **kw: Any
) -> RenderedConfig:
    args: dict[str, Any] = {"hub_awg_ip": HUB, "api_auth": API_AUTH}
    args.update(kw)
    return render_node_config(node or FakeNode(), mirrors or [], **args)


# --------------------------------------------------------------------------- the include rule


def test_first_line_is_exactly_the_include_without_comment() -> None:
    text = render().root_toml
    assert text.startswith('include = "access/access.toml"\n')
    assert text.split("\n", 1)[0] == INCLUDE_LINE
    assert re.match(r'\Ainclude = "access/access\.toml"\n', text)


def test_include_appears_once_and_nothing_else_starts_with_it() -> None:
    lines = render(mirrors=[FakeMirror()]).root_toml.split("\n")
    assert [i for i, ln in enumerate(lines) if ln.strip().startswith("include")] == [0]


def test_template_has_no_comments_metrics_or_extra_toml() -> None:
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    rendered = render(FakeNode(client_mss="1200"), [FakeMirror()]).root_toml
    for body in (text, rendered):
        assert "#" not in body
        assert "metrics_listen" not in body
        assert "extra_toml" not in body
        assert "[access" not in body


def test_template_first_line_is_the_include() -> None:
    assert TEMPLATE_PATH.read_text(encoding="utf-8").startswith(INCLUDE_LINE + "\n")
    assert load_template() == TEMPLATE_PATH.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "template",
    [
        "# comment\n" + INCLUDE_LINE + "\n",
        " " + INCLUDE_LINE + "\n",
        INCLUDE_LINE + " # why\n",
        'include = "access/access.toml"\r\n[general]\n',
        '﻿include = "access/access.toml"\n',
        "[general]\n" + INCLUDE_LINE + "\n",
        'include = "other.toml"\n',
        INCLUDE_LINE,
    ],
)
def test_a_bad_first_line_fails_the_render(template: str) -> None:
    with pytest.raises(RenderError):
        render(template=template)


def test_a_second_include_line_fails_the_render() -> None:
    template = INCLUDE_LINE + '\n[general]\n  include = "x"\n'
    with pytest.raises(RenderError):
        render(template=template)
    with pytest.raises(RenderError):
        render(template=INCLUDE_LINE + '\n[general]\ninclude="x"\n')


def test_an_include_on_the_very_next_line_fails_the_render() -> None:
    with pytest.raises(RenderError, match="include"):
        render(template=INCLUDE_LINE + '\ninclude = "x"\n' + load_template().split("\n", 1)[1])


def test_access_keys_in_the_root_file_fail_the_render() -> None:
    template = load_template() + "\n[access.users]\n"
    with pytest.raises(RenderError):
        render(template=template)
    with pytest.raises(RenderError):
        render(template=load_template() + "\n[access]\nusers = 1\n")


def test_a_template_that_drifts_from_the_intended_values_fails() -> None:
    template = load_template().replace("mask = true", "mask = false")
    with pytest.raises(RenderError, match="differs"):
        render(template=template)


# --------------------------------------------------------------------------- content


def test_values_land_in_the_right_keys() -> None:
    node = FakeNode(
        listen_port=8443,
        api_port=9191,
        public_ipv4="192.0.2.77",
        tls_domain="cdn.example.net",
        use_middle_proxy=False,
        max_connections=1234,
    )
    doc = parse(render(node, hub_awg_ip="10.66.0.9", api_auth="another-api-auth-xyz").root_toml)
    assert doc["include"] == "access/access.toml"
    assert doc["general"]["use_middle_proxy"] is False
    assert doc["general"]["modes"] == {"classic": False, "secure": False, "tls": True}
    assert doc["general"]["links"] == {"show": []}
    server = doc["server"]
    assert server["port"] == 8443
    assert server["max_connections"] == 1234
    assert server["proxy_protocol"] is False
    assert server["proxy_protocol_header_timeout_ms"] == 500
    assert server["api"] == {
        "enabled": True,
        "listen": "0.0.0.0:9191",
        "whitelist": ["10.66.0.9/32", "127.0.0.1/32"],
        "auth_header": "another-api-auth-xyz",
        "read_only": False,
    }
    assert server["listeners"] == [
        {
            "ip": "0.0.0.0",  # noqa: S104
            "port": 8443,
            "proxy_protocol": False,
            "announce": "192.0.2.77",
        }
    ]
    assert doc["censorship"] == {
        "tls_domain": "cdn.example.net",
        "tls_domains": [],
        "mask": True,
        "tls_emulation": True,
        "tls_front_dir": "/var/lib/telemt/tlsfront",
    }


def test_the_direct_listener_is_always_explicit() -> None:
    doc = parse(render().root_toml)
    assert len(doc["server"]["listeners"]) == 1
    assert doc["server"]["listeners"][0]["announce"] == "203.0.113.5"


def test_use_middle_proxy_true_and_false() -> None:
    assert (
        parse(render(FakeNode(use_middle_proxy=True)).root_toml)["general"]["use_middle_proxy"]
        is True
    )
    assert (
        parse(render(FakeNode(use_middle_proxy=False)).root_toml)["general"]["use_middle_proxy"]
        is False
    )


# --------------------------------------------------------------------------- mirrors


def test_without_mirrors_trusted_cidrs_is_an_explicit_empty_list() -> None:
    text = render().root_toml
    assert "proxy_protocol_trusted_cidrs = []\n" in text
    doc = parse(text)
    assert doc["server"]["proxy_protocol_trusted_cidrs"] == []
    assert len(doc["server"]["listeners"]) == 1
    assert doc["censorship"]["tls_domains"] == []


def test_mirror_adds_its_listener_cidr_and_domain() -> None:
    doc = parse(render(mirrors=[FakeMirror()]).root_toml)
    assert doc["server"]["proxy_protocol_trusted_cidrs"] == ["198.51.100.7/32"]
    assert doc["server"]["listeners"][1] == {
        "ip": "0.0.0.0",  # noqa: S104
        "port": 8443,
        "proxy_protocol": True,
    }
    assert doc["server"]["proxy_protocol"] is False
    assert doc["censorship"]["tls_domains"] == ["mirror.example.org"]


def test_the_mirror_port_is_used_for_the_mirror_listener() -> None:
    doc = parse(render(FakeNode(mirror_listen_port=9443), [FakeMirror()]).root_toml)
    assert doc["server"]["listeners"][1]["port"] == 9443


@pytest.mark.parametrize(
    ("source", "cidr"),
    [
        ("198.51.100.7", "198.51.100.7/32"),
        ("2001:db8::1", "2001:db8::1/128"),
        ("::ffff:198.51.100.7", "198.51.100.7/32"),  # IPv4-mapped IPv6 is normalised
        ("2001:0DB8:0:0:0:0:0:0001", "2001:db8::1/128"),
        (" 198.51.100.7 ", "198.51.100.7/32"),
    ],
)
def test_cidr_forms(source: str, cidr: str) -> None:
    doc = parse(render(mirrors=[FakeMirror(mirror_source_ip=source)]).root_toml)
    assert doc["server"]["proxy_protocol_trusted_cidrs"] == [cidr]


def test_cidrs_and_domains_are_sorted_and_unique() -> None:
    mirrors = [
        FakeMirror("198.51.100.9", "b.example.org"),
        FakeMirror("2001:db8::5", "a.example.org"),
        FakeMirror("198.51.100.7", "b.example.org"),
        FakeMirror("198.51.100.9", "c.example.org"),
    ]
    doc = parse(render(mirrors=mirrors).root_toml)
    assert doc["server"]["proxy_protocol_trusted_cidrs"] == [
        "198.51.100.7/32",
        "198.51.100.9/32",
        "2001:db8::5/128",
    ]
    assert doc["censorship"]["tls_domains"] == ["a.example.org", "b.example.org", "c.example.org"]


def test_mirror_order_does_not_change_the_output() -> None:
    a = FakeMirror("198.51.100.7", "a.example.org")
    b = FakeMirror("198.51.100.8", "b.example.org")
    assert render(mirrors=[a, b]) == render(mirrors=[b, a])


def test_retired_mirrors_are_ignored() -> None:
    live = FakeMirror("198.51.100.7")
    gone = FakeMirror("198.51.100.8", retired_at=5)
    assert render(mirrors=[live, gone]) == render(mirrors=[live])
    only_gone = render(mirrors=[gone])
    assert only_gone == render()
    assert len(parse(only_gone.root_toml)["server"]["listeners"]) == 1


@pytest.mark.parametrize(
    "mirror",
    [
        FakeMirror(mirror_source_ip=None),
        FakeMirror(mirror_source_ip=""),
        FakeMirror(mirror_source_ip="not-an-ip"),
        FakeMirror(mirror_source_ip="198.51.100.0/24"),
        FakeMirror(mirror_source_ip="198.51.100.7:443"),
        FakeMirror(mirror_source_ip="0.0.0.0"),  # noqa: S104
        FakeMirror(mirror_source_ip="::"),
        FakeMirror(mirror_source_ip="127.0.0.1"),
        FakeMirror(mirror_source_ip="224.0.0.1"),
        FakeMirror(mirror_source_ip='1.2.3.4", "0.0.0.0/0'),
        FakeMirror(tls_domain="bad_domain"),
        FakeMirror(tls_domain='x.example.org", "evil.com'),
        FakeMirror(kind="direct"),
    ],
)
def test_bad_mirrors_are_refused(mirror: FakeMirror) -> None:
    with pytest.raises(RenderError):
        render(mirrors=[mirror])


def test_a_mirror_never_yields_an_open_trust_list() -> None:
    """No input can produce a wildcard CIDR or a missing list."""
    for mirrors in ([], [FakeMirror()], [FakeMirror("2001:db8::1")]):
        cidrs = parse(render(mirrors=mirrors).root_toml)["server"]["proxy_protocol_trusted_cidrs"]
        assert isinstance(cidrs, list)
        assert all(c.endswith(("/32", "/128")) for c in cidrs)
        assert "0.0.0.0/0" not in cidrs
        assert "::/0" not in cidrs


# --------------------------------------------------------------------------- client_mss


def test_client_mss_only_when_set() -> None:
    assert "client_mss" not in render(FakeNode(client_mss=None)).root_toml
    assert "client_mss" not in render(FakeNode(client_mss="")).root_toml
    text = render(FakeNode(client_mss="1200")).root_toml
    assert parse(text)["server"]["client_mss"] == "1200"
    assert 'client_mss = "1200"\n' in text


@pytest.mark.parametrize("mss", ['1200"\nevil = 1', "12 00", "a" * 33, "1200\n", "١٢"])
def test_bad_client_mss_is_refused(mss: str) -> None:
    with pytest.raises(RenderError, match="client_mss"):
        render(FakeNode(client_mss=mss))


def test_client_mss_does_not_disturb_the_neighbours() -> None:
    with_mss = parse(render(FakeNode(client_mss="900")).root_toml)
    without = parse(render().root_toml)
    del with_mss["server"]["client_mss"]
    assert with_mss == without


# --------------------------------------------------------------------------- validation


@pytest.mark.parametrize("field", ["listen_port", "api_port", "mirror_listen_port"])
@pytest.mark.parametrize("value", [0, -1, 65536, 99999, True, "443", None, 443.0])
def test_bad_ports(field: str, value: object) -> None:
    with pytest.raises(RenderError, match=field):
        render(FakeNode(**{field: value}))  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [1, 65535])
def test_port_boundaries(value: int) -> None:
    assert render(FakeNode(listen_port=value, api_port=9091)).root_toml


def test_ports_must_differ() -> None:
    with pytest.raises(RenderError, match="differ"):
        render(FakeNode(listen_port=9091, api_port=9091))
    with pytest.raises(RenderError, match="differ"):
        render(FakeNode(mirror_listen_port=443), [FakeMirror()])
    # the mirror port is irrelevant while there is no mirror
    assert render(FakeNode(mirror_listen_port=443))


@pytest.mark.parametrize("value", [0, -5, 2**31, True, "50000", None, 1.5])
def test_bad_max_connections(value: object) -> None:
    with pytest.raises(RenderError, match="max_connections"):
        render(FakeNode(max_connections=value))  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [1, 2**31 - 1])
def test_max_connections_boundaries(value: int) -> None:
    assert (
        parse(render(FakeNode(max_connections=value)).root_toml)["server"]["max_connections"]
        == value
    )


@pytest.mark.parametrize("value", [1, 0, "true", None])
def test_use_middle_proxy_must_be_a_bool(value: object) -> None:
    with pytest.raises(RenderError, match="use_middle_proxy"):
        render(FakeNode(use_middle_proxy=value))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "ip",
    [
        "",
        "not-an-ip",
        "256.1.1.1",
        "0.0.0.0",  # noqa: S104
        "127.0.0.1",
        "224.0.0.1",
        "2001:db8::1",  # announce is IPv4
        "203.0.113.5\nevil = 1",
        '203.0.113.5"',
        " 203.0.113.5",
        "203.0.113.05",
    ],
)
def test_bad_public_ipv4(ip: str) -> None:
    with pytest.raises(RenderError, match="public_ipv4"):
        render(FakeNode(public_ipv4=ip))


@pytest.mark.parametrize(
    "domain",
    [
        "",
        "localhost",
        "WWW.EXAMPLE.COM",
        "bad_domain.example.com",
        'a.example.com"\nevil = 1',
        "a.example.com]",
        "пример.рф",
        "a" * 64 + ".example.com",
        ("a" * 60 + ".") * 5 + "com",
        "example.123",
        "a.example.com\n",
        "a b.example.com",
    ],
)
def test_bad_tls_domain(domain: str) -> None:
    with pytest.raises(RenderError, match="tls_domain"):
        render(FakeNode(tls_domain=domain))


@pytest.mark.parametrize(
    "hub",
    [
        "",
        "nope",
        "0.0.0.0",  # noqa: S104
        "::",
        "224.0.0.1",
        "10.66.0.1/32",
        '10.66.0.1"',
        "fe80::1%eth0",
    ],
)
def test_bad_hub_ip(hub: str) -> None:
    with pytest.raises(RenderError, match="hub_awg_ip"):
        render(hub_awg_ip=hub)


def test_ipv6_hub_gets_a_slash_128() -> None:
    doc = parse(render(hub_awg_ip="fd00::1").root_toml)
    assert doc["server"]["api"]["whitelist"] == ["fd00::1/128", "127.0.0.1/32"]


def test_ipv4_hub_gets_a_slash_32() -> None:
    doc = parse(render().root_toml)
    assert doc["server"]["api"]["whitelist"] == [f"{HUB}/32", "127.0.0.1/32"]


@pytest.mark.parametrize(
    "auth",
    [
        "",
        "short",
        "k" * 7,
        "a" * 513,
        'has"quote-1234',
        "back\\slash-1234",
        " leading-space-1234",
        "trailing-space-1234 ",
        "new\nline-12345678",
        "tab\tinside-12345678",
        "unicode-пароль-1234",
        "del\x7fchar-12345678",
    ],
)
def test_bad_api_auth_and_the_error_never_echoes_it(auth: str) -> None:
    with pytest.raises(RenderError) as exc:
        render(api_auth=auth)
    text = str(exc.value) + repr(exc.value)
    if len(auth.strip()) >= 4:
        assert auth.strip() not in text
    assert "api_auth" in str(exc.value)


@pytest.mark.parametrize("length", [8, 512])
def test_api_auth_length_boundaries(length: int) -> None:
    auth = "k" * length
    assert parse(render(api_auth=auth).root_toml)["server"]["api"]["auth_header"] == auth


def test_api_auth_with_toml_significant_characters_round_trips() -> None:
    auth = "a]b[c=d#e'f{g}h,i.j$k"
    assert parse(render(api_auth=auth).root_toml)["server"]["api"]["auth_header"] == auth


# --------------------------------------------------------------------------- determinism, repr


def test_render_is_deterministic_and_the_sha_matches() -> None:
    a = render(FakeNode(client_mss="1200"), [FakeMirror()])
    b = render(FakeNode(client_mss="1200"), [FakeMirror()])
    assert a == b
    assert a.root_sha == hashlib.sha256(a.root_toml.encode("utf-8")).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", a.root_sha)


def test_every_input_changes_the_sha() -> None:
    base = render(FakeNode(), [FakeMirror()]).root_sha
    variants = [
        render(FakeNode(listen_port=444), [FakeMirror()]),
        render(FakeNode(api_port=9092), [FakeMirror()]),
        render(FakeNode(max_connections=1), [FakeMirror()]),
        render(FakeNode(use_middle_proxy=False), [FakeMirror()]),
        render(FakeNode(public_ipv4="203.0.113.6"), [FakeMirror()]),
        render(FakeNode(tls_domain="other.example.com"), [FakeMirror()]),
        render(FakeNode(client_mss="1"), [FakeMirror()]),
        render(FakeNode(mirror_listen_port=8444), [FakeMirror()]),
        render(FakeNode(), [FakeMirror("198.51.100.8")]),
        render(FakeNode(), [FakeMirror(tls_domain="other.example.org")]),
        render(FakeNode(), []),
        render(FakeNode(), [FakeMirror()], hub_awg_ip="10.66.0.2"),
        render(FakeNode(), [FakeMirror()], api_auth="a-different-api-auth"),
    ]
    shas = {v.root_sha for v in variants}
    assert base not in shas
    assert len(shas) == len(variants)


def test_repr_hides_the_config() -> None:
    cfg = render()
    assert API_AUTH not in repr(cfg)
    assert "auth_header" not in repr(cfg)
    assert cfg.root_sha in repr(cfg)
    assert isinstance(cfg, RenderedConfig)


def test_errors_never_carry_config_lines() -> None:
    with pytest.raises(RenderError) as exc:
        render(template=load_template().replace("mask = true", "mask = false"))
    assert API_AUTH not in str(exc.value)
    assert "auth_header" not in str(exc.value)


def test_a_template_failure_is_a_render_error() -> None:
    with pytest.raises(RenderError, match="template"):
        render(template=INCLUDE_LINE + "\n{{ missing_variable }}\n")
    with pytest.raises(RenderError, match="template"):
        render(template=INCLUDE_LINE + "\n{% if %}\n")


def test_the_template_runs_in_a_sandbox() -> None:
    evil = INCLUDE_LINE + "\n{{ ''.__class__.__mro__[1].__subclasses__() }}\n"
    with pytest.raises(RenderError):
        render(template=evil)
    with pytest.raises(RenderError):
        render(template=INCLUDE_LINE + "\n{{ cycler.__init__.__globals__ }}\n")


def test_a_missing_template_dir_is_a_render_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MTPANEL_NODE_ASSETS_DIR", "/nonexistent-dir-for-test")
    with pytest.raises(RenderError, match="template"):
        render_node_config(FakeNode(), [], HUB, API_AUTH)


# --------------------------------------------------------------------------- the string escaper


@pytest.mark.parametrize(
    ("raw", "literal"),
    [
        ("plain", '"plain"'),
        ('a"b', '"a\\"b"'),
        ("a\\b", '"a\\\\b"'),
        ("a\nb", '"a\\nb"'),
        ("a\r\nb", '"a\\r\\nb"'),
        ("a\tb", '"a\\tb"'),
        ("\x00", '"\\u0000"'),
        ("\x1f", '"\\u001F"'),
        ("\x7f", '"\\u007F"'),
        ("é", '"é"'),
        ("]", '"]"'),
        ("", '""'),
    ],
)
def test_toml_string_literals(raw: str, literal: str) -> None:
    assert toml_string(raw) == literal
    assert parse(f"k = {literal}\n")["k"] == raw


def test_toml_string_refuses_lone_surrogates_and_non_strings() -> None:
    with pytest.raises(RenderError):
        toml_string("\ud800")
    with pytest.raises(RenderError):
        toml_string(cast(str, 5))
