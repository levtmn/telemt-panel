"""Unit tests for mtpanel.links (ported from v1-panel/tests/test_links.py, plus new cases)."""

from __future__ import annotations

import dataclasses
import importlib.util
import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from unittest import mock
from unittest.mock import MagicMock

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel import links as links_module
from mtpanel.links import (
    SECRET_RE,
    USER_NAME_RE,
    EntryPointLike,
    Link,
    build_links,
    generate_secret,
    is_valid_secret,
    is_valid_username,
    parse_secret_from_tg_link,
)

PROP = settings(max_examples=300, deadline=None, derandomize=True)

SECRET = "0123456789abcdef0123456789abcdef"  # same fake secret as the legacy test


@dataclass(frozen=True)
class EP:
    label: str
    host: str
    port: int
    tls_domain: str


class OrmLike:
    """Plain mutable object, like a SQLAlchemy mapped row."""

    def __init__(self, label: str, host: str, port: int, tls_domain: str) -> None:
        self.label = label
        self.host = host
        self.port = port
        self.tls_domain = tls_domain


# The two entry points of the legacy test config (``[[links]]`` A and B).
LEGACY_EPS = [
    EP("A", "203.0.113.10", 443, "a.example.com"),
    EP("B", "203.0.113.11", 8443, "b.example.com"),
]


LEGACY_FORMAT = "tg://proxy?server=%s&port=%d&secret=ee%s%s"


def legacy_url(server: str, port: int, secret: str, domain: str) -> str:
    """The exact legacy formula from v1-panel/app.py build_links()."""
    return LEGACY_FORMAT % (server, int(port), secret, domain.encode().hex())


# ---------------------------------------------------------------------------
# build_links: legacy tests ported
# ---------------------------------------------------------------------------


def test_build_links_shape() -> None:
    links = build_links(SECRET, LEGACY_EPS)
    assert [link.label for link in links] == ["A", "B"]
    assert links[0].url == (
        "tg://proxy?server=203.0.113.10&port=443&secret=ee" + SECRET + b"a.example.com".hex()
    )
    assert "port=8443" in links[1].url


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "xyz",
        "0123",
        SECRET + "00",
        "g" * 32,
        SECRET + "\n",  # the legacy "$" anchor accepted a trailing newline
        "\n" + SECRET,
        " " + SECRET,
        SECRET + " ",
        SECRET[:-1],
        "0" * 31 + chr(0x660),  # Arabic-indic digit zero is not hex
    ],
)
def test_build_links_rejects_bad_secret(bad: str) -> None:
    assert build_links(bad, LEGACY_EPS) == []


@pytest.mark.parametrize("bad", [None, 123, b"0123456789abcdef0123456789abcdef"])
def test_build_links_rejects_non_str_secret(bad: object) -> None:
    assert build_links(bad, LEGACY_EPS) == []  # type: ignore[arg-type]


def test_build_links_url_is_byte_identical_to_legacy() -> None:
    links = build_links(SECRET, LEGACY_EPS)
    assert links[0].url == legacy_url("203.0.113.10", 443, SECRET, "a.example.com")
    assert links[1].url == legacy_url("203.0.113.11", 8443, SECRET, "b.example.com")


@given(
    secret=st.from_regex(r"[0-9a-fA-F]{32}", fullmatch=True),
    host=st.one_of(
        st.ip_addresses(v=4).map(str),
        st.from_regex(r"[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?(\.[a-z0-9]{1,10}){1,3}", fullmatch=True),
    ),
    port=st.integers(min_value=1, max_value=65535),
    domain=st.from_regex(
        r"[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?(\.[a-z0-9]{2,10}){1,3}", fullmatch=True
    ),
)
@PROP
def test_build_links_matches_legacy_formula_property(
    secret: str, host: str, port: int, domain: str
) -> None:
    (link,) = build_links(secret, [EP("x", host, port, domain)])
    assert link.url == legacy_url(host, port, secret, domain)


def test_build_links_keeps_secret_case_as_given() -> None:
    upper = SECRET.upper()
    (link,) = build_links(upper, [LEGACY_EPS[0]])
    assert f"secret=ee{upper}" in link.url
    assert link.url == legacy_url("203.0.113.10", 443, upper, "a.example.com")


# ---------------------------------------------------------------------------
# build_links: new behaviour
# ---------------------------------------------------------------------------


def test_link_fields_and_web_url() -> None:
    (link,) = build_links(SECRET, [LEGACY_EPS[1]])
    query = "server=203.0.113.11&port=8443&secret=ee" + SECRET + b"b.example.com".hex()
    assert link == Link(
        label="B",
        url="tg://proxy?" + query,
        web_url="https://t.me/proxy?" + query,
        host="203.0.113.11",
        port=8443,
        tls_domain="b.example.com",
    )


def test_link_is_frozen() -> None:
    (link,) = build_links(SECRET, [LEGACY_EPS[0]])
    with pytest.raises(dataclasses.FrozenInstanceError):
        link.url = "x"  # type: ignore[misc]


def test_build_links_accepts_any_iterable_and_orm_like_objects() -> None:
    eps = (OrmLike("one", "198.51.100.7", 443, "x.example.org"),)
    assert [link.label for link in build_links(SECRET, iter(eps))] == ["one"]
    assert build_links(SECRET, []) == []
    assert build_links(SECRET, iter(())) == []


def test_entry_point_like_protocol_accepts_frozen_dataclass() -> None:
    ep: EntryPointLike = EP("A", "203.0.113.10", 443, "a.example.com")
    assert ep.label == "A"


def test_build_links_preserves_order() -> None:
    eps = [EP(str(i), f"203.0.113.{i}", 443, "a.example.com") for i in range(1, 8)]
    assert [link.label for link in build_links(SECRET, eps)] == [str(i) for i in range(1, 8)]


def test_build_links_does_not_log_or_leak_secret_on_error(caplog: pytest.LogCaptureFixture) -> None:
    with pytest.raises(ValueError, match="invalid port") as info:
        build_links(SECRET, [EP("bad", "203.0.113.10", 0, "a.example.com")])
    assert SECRET not in str(info.value)
    assert SECRET not in caplog.text


@pytest.mark.parametrize(
    ("ep", "message"),
    [
        (EP("p0", "203.0.113.10", 0, "a.example.com"), "invalid port"),
        (EP("p65536", "203.0.113.10", 65536, "a.example.com"), "invalid port"),
        (EP("neg", "203.0.113.10", -1, "a.example.com"), "invalid port"),
        (EP("nohost", "", 443, "a.example.com"), "empty host"),
        (EP("nodomain", "203.0.113.10", 443, ""), "empty tls_domain"),
    ],
)
def test_build_links_rejects_structurally_invalid_entry_points(ep: EP, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        build_links(SECRET, [ep])


def test_build_links_edge_ports() -> None:
    low, high = build_links(
        SECRET,
        [
            EP("lo", "203.0.113.10", 1, "a.example.com"),
            EP("hi", "203.0.113.10", 65535, "a.example.com"),
        ],
    )
    assert "port=1&" in low.url
    assert "port=65535&" in high.url


def test_build_links_cannot_inject_query_parameters_through_host() -> None:
    (link,) = build_links(SECRET, [EP("evil", "1.2.3.4&secret=ee00", 443, "a.example.com")])
    assert link.url.count("secret=") == 1
    assert "%26" in link.url


def test_build_links_ipv6_literal_is_kept_readable() -> None:
    (link,) = build_links(SECRET, [EP("v6", "2001:db8::1", 443, "a.example.com")])
    assert link.url.startswith("tg://proxy?server=2001:db8::1&port=443&")
    (link,) = build_links(SECRET, [EP("v6b", "[2001:db8::1]", 443, "a.example.com")])
    assert link.url.startswith("tg://proxy?server=[2001:db8::1]&port=443&")


def test_build_links_non_ascii_domain_is_utf8_hex() -> None:
    (link,) = build_links(SECRET, [EP("idn", "203.0.113.10", 443, "пример.рф")])
    assert link.url.endswith("ee" + SECRET + "пример.рф".encode().hex())


def test_build_links_link_roundtrips_through_parse() -> None:
    for link in build_links(SECRET, LEGACY_EPS):
        assert parse_secret_from_tg_link(link.url) == SECRET
        assert parse_secret_from_tg_link(link.web_url) == SECRET


# ---------------------------------------------------------------------------
# SECRET_RE / USER_NAME_RE
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [SECRET, SECRET.upper(), "A" * 32, "0" * 32, "aB" * 16])
def test_secret_re_accepts(value: str) -> None:
    assert SECRET_RE.match(value)
    assert is_valid_secret(value)


@pytest.mark.parametrize(
    "value", ["", SECRET + "0", SECRET[:-1], SECRET + "\n", "g" * 32, " " * 32, "0" * 31 + "-"]
)
def test_secret_re_rejects(value: str) -> None:
    assert not SECRET_RE.match(value)
    assert not is_valid_secret(value)


@pytest.mark.parametrize("value", [None, 5, b"0" * 32, ["0" * 32]])
def test_is_valid_secret_rejects_non_str(value: object) -> None:
    assert not is_valid_secret(value)


@pytest.mark.parametrize(
    "name",
    ["a", "alice", "Alice_01", "a.b-c", "_probe", "0", "x" * 64, "-", "...", "A-Z_a.z-09"],
)
def test_user_name_re_accepts(name: str) -> None:
    assert USER_NAME_RE.match(name)
    assert is_valid_username(name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "x" * 65,
        "al ice",
        "alice\n",
        "\nalice",
        "ali/ce",
        "алиса",
        "a@b",
        "a\x00b",
        "a\tb",
        "a,b",
        "a=b",
        "a​",
    ],
)
def test_user_name_re_rejects(name: str) -> None:
    assert not USER_NAME_RE.match(name)
    assert not is_valid_username(name)


def test_regexes_keep_legacy_semantics() -> None:
    # legacy: ^[0-9a-fA-F]{32}$ and ^[A-Za-z0-9_.\-]{1,64}$ (the newline hole is closed, and
    # the dot-only names "." and ".." are refused: they cannot be addressed in a URL path)
    assert SECRET_RE.pattern.startswith("^[0-9a-fA-F]{32}")
    assert r"[A-Za-z0-9_.\-]{1,64}" in USER_NAME_RE.pattern


@given(st.text(max_size=80))
@PROP
def test_username_matches_legacy_semantics_property(name: str) -> None:
    legacy = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
    expected = (
        legacy.match(name) is not None and not name.endswith("\n") and name not in (".", "..")
    )
    assert is_valid_username(name) is expected


# ---------------------------------------------------------------------------
# generate_secret
# ---------------------------------------------------------------------------


def test_generate_secret_format() -> None:
    for _ in range(50):
        value = generate_secret()
        assert re.fullmatch(r"[0-9a-f]{32}", value)
        assert is_valid_secret(value)


def test_generate_secret_uses_token_hex_16(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def fake_token_hex(nbytes: int) -> str:
        calls.append(nbytes)
        return "ab" * nbytes

    monkeypatch.setattr(links_module.secrets, "token_hex", fake_token_hex)
    assert generate_secret() == "ab" * 16
    assert calls == [16]


def test_generate_secret_is_not_constant() -> None:
    assert len({generate_secret() for _ in range(20)}) == 20


# ---------------------------------------------------------------------------
# parse_secret_from_tg_link
# ---------------------------------------------------------------------------

DOMAIN_HEX = b"a.example.com".hex()


@pytest.mark.parametrize(
    "value",
    [
        # bare secrets
        SECRET,
        SECRET.upper(),
        f"  {SECRET}\n",
        # ee / dd prefixed
        "ee" + SECRET,
        "ee" + SECRET + DOMAIN_HEX,
        "EE" + SECRET.upper() + DOMAIN_HEX.upper(),
        "dd" + SECRET,
        # tg:// links
        f"tg://proxy?server=203.0.113.10&port=443&secret=ee{SECRET}{DOMAIN_HEX}",
        f"tg://proxy?server=203.0.113.10&port=443&secret=dd{SECRET}",
        f"tg://proxy?server=203.0.113.10&port=443&secret={SECRET}",
        f"tg://proxy?secret=ee{SECRET}{DOMAIN_HEX}&server=203.0.113.10&port=443",
        f"TG://proxy/?server=x&port=1&secret=ee{SECRET}",
        f"tg:proxy?server=x&port=1&secret=ee{SECRET}",
        # web links
        f"https://t.me/proxy?server=203.0.113.10&port=443&secret=ee{SECRET}{DOMAIN_HEX}",
        f"http://t.me/proxy?server=x&port=443&secret=ee{SECRET}",
        f"https://telegram.me/proxy?server=x&port=443&secret=ee{SECRET}",
        f"https://telegram.dog/proxy?server=x&port=443&secret=ee{SECRET}",
        f"https://T.ME/proxy/?server=x&port=443&secret=ee{SECRET}",
        f"t.me/proxy?server=x&port=443&secret=ee{SECRET}",
        f"  https://t.me/proxy?server=x&port=443&secret=ee{SECRET}  \n",
        f"https://t.me/proxy?server=x&port=443&secret=ee{SECRET}&extra=1#frag",
        f"https://t.me/proxy?server=x&amp;port=443&amp;secret=ee{SECRET}",  # pasted from HTML
        f"https://t.me/proxy?server=x&port=443&secret=%65%65{SECRET}",  # percent-encoded
    ],
)
def test_parse_secret_accepts(value: str) -> None:
    assert parse_secret_from_tg_link(value) == SECRET


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "xyz",
        SECRET[:-1],
        SECRET + "0",  # 33 chars
        "0" * 64,
        "ee" + SECRET[:-1],
        "ee" + SECRET + "abc",  # odd-length tail is not a domain hex
        "ee" + SECRET + "zz",
        "dd" + SECRET + DOMAIN_HEX,  # dd carries no domain
        "ff" + SECRET,
        "g" * 32,
        "tg://proxy?server=x&port=443",  # no secret
        "tg://proxy?server=x&port=443&secret=",
        "tg://proxy?server=x&port=443&secret=notahexsecret",
        f"tg://proxy?server=x&port=443&secret=ee{SECRET}&secret=ee{'1' * 32}",  # ambiguous
        f"tg://socks?server=x&port=443&secret=ee{SECRET}",  # not a proxy link
        f"https://example.com/proxy?secret=ee{SECRET}",  # wrong host
        f"https://t.me/joinchat?secret=ee{SECRET}",  # wrong path
        f"https://evilt.me/proxy?secret=ee{SECRET}",
        f"https://t.me.evil.com/proxy?secret=ee{SECRET}",
        f"ftp://t.me/proxy?secret=ee{SECRET}",
        f"javascript:alert(1)//secret=ee{SECRET}",
        "https://t.me/proxy?secret=" + "A" * 43,  # base64url secrets are not supported
        "http://[::1",  # urlsplit raises ValueError
        "x" * 5000,
    ],
)
def test_parse_secret_rejects(value: str) -> None:
    assert parse_secret_from_tg_link(value) is None


def test_parse_secret_accepts_same_secret_repeated() -> None:
    value = f"tg://proxy?server=x&port=443&secret=ee{SECRET}&secret=ee{SECRET}"
    assert parse_secret_from_tg_link(value) == SECRET


@pytest.mark.parametrize("value", [None, 123, b"abc"])
def test_parse_secret_never_raises_on_non_str(value: object) -> None:
    assert parse_secret_from_tg_link(value) is None  # type: ignore[arg-type]


@given(st.text(max_size=200))
@PROP
def test_parse_secret_never_raises_and_returns_valid_secret_or_none(text: str) -> None:
    result = parse_secret_from_tg_link(text)
    assert result is None or re.fullmatch(r"[0-9a-f]{32}", result)


@given(
    secret=st.from_regex(r"[0-9a-fA-F]{32}", fullmatch=True),
    host=st.ip_addresses(v=4).map(str),
    port=st.integers(min_value=1, max_value=65535),
    domain=st.from_regex(
        r"[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?(\.[a-z0-9]{2,10}){1,3}", fullmatch=True
    ),
)
@PROP
def test_build_then_parse_roundtrip_property(
    secret: str, host: str, port: int, domain: str
) -> None:
    (link,) = build_links(secret, [EP("x", host, port, domain)])
    assert parse_secret_from_tg_link(link.url) == secret.lower()
    assert parse_secret_from_tg_link(link.web_url) == secret.lower()


# ---------------------------------------------------------------------------
# Byte-identity with the REAL legacy code (v1-panel/app.py), not a hand-copied formula
# ---------------------------------------------------------------------------

LEGACY_APP = Path(__file__).resolve().parents[2] / "legacy" / "app.py"
LEGACY_CONFIG = """
[admin]
username = "admin"
password_hash = "not-a-real-hash"
[app]
secret_key = "not-a-real-key"
url_prefix = "/admin"
cookie_secure = false
[telemt]
config_path = "/nonexistent/telemt.toml"
service_name = "telemt"
[[links]]
label = "A"
server = "203.0.113.10"
domain = "a.example.com"
[[links]]
label = "B"
server = "203.0.113.11"
domain = "b.example.com"
port = 8443
"""


@pytest.fixture(scope="module")
def legacy_app(tmp_path_factory: pytest.TempPathFactory) -> Iterator[ModuleType]:
    """The real ``v1-panel/app.py``, imported with a throwaway config.

    Flask and bcrypt are not dependencies of v2, so they are replaced by mocks while the module
    is executed (its top level only builds a Flask app object); ``build_links`` and the regexes
    are plain Python and run unchanged. Nothing is written next to the legacy sources.
    """
    if not LEGACY_APP.is_file():
        pytest.skip("the v1 panel (reference implementation) is not part of this repository")
    config = tmp_path_factory.mktemp("legacy") / "config.toml"
    config.write_text(LEGACY_CONFIG)
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("TELEMT_PANEL_CONFIG", str(config))
        patch.setattr(sys, "dont_write_bytecode", True)
        for name in ("flask", "bcrypt"):
            patch.setitem(sys.modules, name, MagicMock())
        spec = importlib.util.spec_from_file_location("legacy_app_under_test", LEGACY_APP)
        assert spec is not None
        assert spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        yield module
    assert config.read_text() == LEGACY_CONFIG  # the legacy bootstrap must not have rewritten it


def legacy_pairs(
    legacy_app: ModuleType, secret: str, entries: list[dict[str, object]]
) -> list[tuple[str, str]]:
    with mock.patch.object(legacy_app, "PROXY_LINKS", entries):
        return [(link["label"], link["url"]) for link in legacy_app.build_links(secret)]


def test_legacy_fixture_runs_the_real_code(legacy_app: ModuleType) -> None:
    assert [e["label"] for e in legacy_app.PROXY_LINKS] == ["A", "B"]
    assert legacy_app.SECRET_RE.pattern == "^[0-9a-fA-F]{32}$"
    assert legacy_app.USER_NAME_RE.pattern == r"^[A-Za-z0-9_.\-]{1,64}$"


def test_build_links_matches_the_legacy_function_for_the_legacy_test_config(
    legacy_app: ModuleType,
) -> None:
    expected = [(link["label"], link["url"]) for link in legacy_app.build_links(SECRET)]
    assert expected  # two links
    assert [(link.label, link.url) for link in build_links(SECRET, LEGACY_EPS)] == expected


@given(
    secret=st.from_regex(r"[0-9a-fA-F]{32}", fullmatch=True),
    entries=st.lists(
        st.builds(
            EP,
            label=st.text(min_size=1, max_size=12),
            host=st.one_of(
                st.ip_addresses(v=4).map(str),
                st.ip_addresses(v=6).map(str),
                st.ip_addresses(v=6).map(lambda a: f"[{a}]"),
                st.from_regex(
                    r"[A-Za-z0-9]([A-Za-z0-9_-]{0,20}[A-Za-z0-9])?(\.[a-z]{2,10}){1,3}",
                    fullmatch=True,
                ),
            ),
            port=st.integers(min_value=1, max_value=65535),
            tls_domain=st.one_of(
                st.from_regex(
                    r"[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?(\.[a-z]{2,10}){1,3}", fullmatch=True
                ),
                st.sampled_from(["пример.рф", "xn--e1afmkfd.xn--p1ai", "Mixed.Case.Example.COM"]),
            ),
        ),
        min_size=1,
        max_size=5,
    ),
)
@PROP
def test_build_links_is_byte_identical_to_the_real_legacy_function(
    legacy_app: ModuleType, secret: str, entries: list[EP]
) -> None:
    legacy_entries: list[dict[str, object]] = [
        {"label": e.label, "server": e.host, "domain": e.tls_domain, "port": e.port}
        for e in entries
    ]
    expected = legacy_pairs(legacy_app, secret, legacy_entries)
    assert [(link.label, link.url) for link in build_links(secret, entries)] == expected


def test_legacy_default_port_is_443(legacy_app: ModuleType) -> None:
    entries: list[dict[str, object]] = [
        {"label": "x", "server": "203.0.113.10", "domain": "a.example.com"}  # no port key
    ]
    (legacy_link,) = legacy_pairs(legacy_app, SECRET, entries)
    (link,) = build_links(SECRET, [EP("x", "203.0.113.10", 443, "a.example.com")])
    assert (link.label, link.url) == legacy_link


SECRET_LIKE = st.one_of(
    st.text(alphabet="0123456789abcdefABCDEFg \n", max_size=40),
    st.from_regex(r"[0-9a-fA-F]{32}\n?", fullmatch=True),
    st.from_regex(r"[0-9a-fA-F]{30,34}", fullmatch=True),
    st.text(max_size=40),
)


@given(SECRET_LIKE)
@PROP
def test_secret_acceptance_matches_the_real_legacy_regex(legacy_app: ModuleType, text: str) -> None:
    # The only difference: legacy "$" also matched before a trailing newline (``\Z`` here).
    legacy_accepts = legacy_app.SECRET_RE.match(text) is not None
    assert is_valid_secret(text) == (legacy_accepts and not text.endswith("\n"))
    assert (build_links(text, LEGACY_EPS) != []) == is_valid_secret(text)
    if legacy_accepts and not text.endswith("\n"):
        with mock.patch.object(
            legacy_app, "PROXY_LINKS", [{"label": "A", "server": "h", "domain": "d"}]
        ):
            assert legacy_app.build_links(text) != []
    if text.endswith("\n") and legacy_accepts:
        # the newline case really is a hole in the legacy code: the link would contain a newline
        legacy_urls = legacy_pairs(legacy_app, text, [{"label": "A", "server": "h", "domain": "d"}])
        assert "\n" in legacy_urls[0][1]


@given(st.text(alphabet="abcXYZ019_.-/ \n\u00e9", max_size=70))
@PROP
def test_username_acceptance_matches_the_real_legacy_regex(
    legacy_app: ModuleType, name: str
) -> None:
    legacy_accepts = legacy_app.USER_NAME_RE.match(name) is not None
    # differences from v1: the trailing-newline hole is closed and "." / ".." are refused
    assert is_valid_username(name) == (
        legacy_accepts and not name.endswith("\n") and name not in (".", "..")
    )


@pytest.mark.parametrize("name", [".", ".."])
def test_dot_names_are_not_valid_usernames(name: str) -> None:
    """A client normalises '.' and '..' away in /v1/users/<name> (found against real telemt)."""
    assert not is_valid_username(name)
    assert USER_NAME_RE.match(name) is None


@pytest.mark.parametrize("name", ["...", ".a", "a.", "a..b", "-", "_", "a.b-c_d"])
def test_names_containing_dots_are_still_valid(name: str) -> None:
    assert is_valid_username(name)
