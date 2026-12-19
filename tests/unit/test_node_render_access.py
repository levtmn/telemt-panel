"""``access/access.toml`` rendering (design 10.3): eight tables, secrets, rev_map."""

from __future__ import annotations

import hashlib
import re
from typing import cast

import pytest

from mtpanel.domain.desired import SYSTEM_LIMITS, Absent, Limits, Present
from mtpanel.domain.node_render import (
    ACCESS_TABLES,
    AccessUser,
    RenderedAccess,
    RenderError,
    render_access_toml,
    render_node_config,
    verify_pair,
)
from mtpanel.timeutil import to_telemt_rfc3339
from tests.unit.test_node_render_support import (
    API_AUTH,
    HUB,
    SECRET_A,
    SECRET_B,
    SECRET_C,
    TAG,
    FakeNode,
    parse,
    present,
    user,
)

EXPECTED_TABLES = [
    "users",
    "user_enabled",
    "user_expirations",
    "user_ad_tags",
    "user_max_tcp_conns",
    "user_data_quota",
    "user_rate_limits",
    "user_max_unique_ips",
]


def test_the_eight_tables_are_the_design_list_in_order() -> None:
    assert list(ACCESS_TABLES) == EXPECTED_TABLES


def test_empty_snapshot_declares_all_eight_tables() -> None:
    out = render_access_toml([])
    assert parse(out.text) == {"access": {name: {} for name in EXPECTED_TABLES}}
    assert re.findall(r"^\[access\.(\w+)\]$", out.text, re.MULTILINE) == EXPECTED_TABLES
    assert out.text.endswith("\n")
    assert out.rev_map == {}


def test_all_tables_present_whatever_the_users() -> None:
    cases = [
        [],
        [user(1, "a")],
        [user(1, "a", state=present(enabled=False))],
        [user(1, "a", state=Absent())],
        [user(1, "a", state=present(limits=Limits(max_unique_ips=1)))],
    ]
    for users in cases:
        doc = parse(render_access_toml(users).text)
        assert set(doc) == {"access"}
        assert set(doc["access"]) == set(EXPECTED_TABLES)


def test_a_plain_user_only_appears_in_users() -> None:
    doc = parse(render_access_toml([user(1, "alice", state=present(SECRET_A))]).text)["access"]
    assert doc["users"] == {"alice": SECRET_A}
    for name in EXPECTED_TABLES[1:]:
        assert doc[name] == {}


def test_every_field_lands_in_its_table() -> None:
    state = Present(
        secret=SECRET_A,
        enabled=False,
        expiration=1_800_000_000,
        limits=Limits(
            user_ad_tag=TAG,
            max_tcp_conns=7,
            data_quota_bytes=123456789012,
            rate_limit_up_bps=1000,
            rate_limit_down_bps=2000,
            max_unique_ips=3,
        ),
    )
    doc = parse(render_access_toml([user(1, "alice", state=state)]).text)["access"]
    assert doc["users"] == {"alice": SECRET_A}
    assert doc["user_enabled"] == {"alice": False}
    assert doc["user_expirations"] == {"alice": to_telemt_rfc3339(1_800_000_000)}
    assert doc["user_expirations"]["alice"] == "2027-01-15T08:00:00Z"
    assert doc["user_ad_tags"] == {"alice": TAG}
    assert doc["user_max_tcp_conns"] == {"alice": 7}
    assert doc["user_data_quota"] == {"alice": 123456789012}
    assert doc["user_rate_limits"] == {"alice": {"up_bps": 1000, "down_bps": 2000}}
    assert doc["user_max_unique_ips"] == {"alice": 3}


def test_enabled_users_have_no_user_enabled_entry() -> None:
    """Only ``false`` is meaningful in telemt; ``true`` is the same as no entry."""
    doc = parse(render_access_toml([user(1, "a", state=present(enabled=True))]).text)["access"]
    assert doc["user_enabled"] == {}
    doc = parse(render_access_toml([user(1, "a", state=present(enabled=False))]).text)["access"]
    assert doc["user_enabled"] == {"a": False}


def test_expiration_is_the_telemt_spelling() -> None:
    doc = parse(render_access_toml([user(1, "a", state=present(expiration=0))]).text)["access"]
    assert doc["user_expirations"] == {"a": "1970-01-01T00:00:00Z"}
    no_expiry = parse(render_access_toml([user(1, "a")]).text)["access"]
    assert no_expiry["user_expirations"] == {}


def test_rate_limits_one_direction_only() -> None:
    up = present(limits=Limits(rate_limit_up_bps=5))
    down = present(limits=Limits(rate_limit_down_bps=9))
    doc = parse(render_access_toml([user(1, "a", state=up), user(2, "b", state=down)]).text)
    assert doc["access"]["user_rate_limits"] == {
        "a": {"up_bps": 5, "down_bps": 0},
        "b": {"up_bps": 0, "down_bps": 9},
    }


def test_the_system_user_carries_its_caps() -> None:
    state = present(SECRET_B, limits=SYSTEM_LIMITS)
    doc = parse(render_access_toml([user(9, "_probe", state=state)]).text)["access"]
    assert doc["users"] == {"_probe": SECRET_B}
    assert doc["user_max_tcp_conns"] == {"_probe": 16}
    assert doc["user_max_unique_ips"] == {"_probe": 2}


def test_absent_users_are_not_written() -> None:
    out = render_access_toml([user(1, "gone", state=Absent()), user(2, "kept")])
    doc = parse(out.text)["access"]
    assert doc["users"] == {"kept": SECRET_A}
    assert "gone" not in out.text


# --------------------------------------------------------------------------- rev_map


def test_rev_map_maps_every_user_id_to_its_rev() -> None:
    out = render_access_toml(
        [
            user(10, "a", rev=3),
            user(2, "b", rev=1, state=present(enabled=False)),
            user(77, "c", rev=0, state=Absent()),
            user(5, "d", rev=999),
        ]
    )
    assert dict(out.rev_map) == {10: 3, 2: 1, 77: 0, 5: 999}


def test_rev_map_does_not_depend_on_the_input_order() -> None:
    users = [user(i, f"u{i}", rev=i * 3) for i in range(1, 6)]
    forward = render_access_toml(users)
    backward = render_access_toml(list(reversed(users)))
    assert forward.text == backward.text
    assert forward.sha == backward.sha
    assert dict(forward.rev_map) == dict(backward.rev_map)


def test_rev_does_not_change_the_file() -> None:
    a = render_access_toml([user(1, "a", rev=1)])
    b = render_access_toml([user(1, "a", rev=2)])
    assert a.text == b.text
    assert a.sha == b.sha
    assert dict(a.rev_map) != dict(b.rev_map)


@pytest.mark.parametrize("rev", [-1, True, 1.5, "1", None])
def test_bad_rev(rev: object) -> None:
    with pytest.raises(RenderError, match="rev"):
        render_access_toml([AccessUser(1, "a", cast(int, rev), present())])


@pytest.mark.parametrize("uid", [True, 1.5, "1", None])
def test_bad_user_id(uid: object) -> None:
    with pytest.raises(RenderError, match="user_id"):
        render_access_toml([AccessUser(cast(int, uid), "a", 1, present())])


# --------------------------------------------------------------------------- determinism


def test_users_are_sorted_by_name_and_the_sha_is_stable() -> None:
    users = [user(1, "zed"), user(2, "alice", state=present(SECRET_B)), user(3, "Bob")]
    out = render_access_toml(users)
    assert re.findall(r'^"(\w+)" = ', out.text.split("[access.user_enabled]")[0], re.M) == [
        "Bob",
        "alice",
        "zed",
    ]
    again = render_access_toml(users)
    assert out == again
    assert out.sha == hashlib.sha256(out.text.encode("utf-8")).hexdigest()


def test_any_change_changes_the_sha() -> None:
    base = render_access_toml([user(1, "a", state=present(SECRET_A, expiration=100))]).sha
    others = [
        render_access_toml([user(1, "b", state=present(SECRET_A, expiration=100))]),
        render_access_toml([user(1, "a", state=present(SECRET_B, expiration=100))]),
        render_access_toml([user(1, "a", state=present(SECRET_A, expiration=101))]),
        render_access_toml([user(1, "a", state=present(SECRET_A, expiration=None))]),
        render_access_toml([user(1, "a", state=present(SECRET_A, expiration=100, enabled=False))]),
        render_access_toml(
            [user(1, "a", state=present(SECRET_A, expiration=100, limits=Limits(max_tcp_conns=1)))]
        ),
        render_access_toml([]),
    ]
    assert base not in {o.sha for o in others}
    assert len({o.sha for o in others}) == len(others)


# --------------------------------------------------------------------------- hostile input


@pytest.mark.parametrize(
    "name",
    [
        "",
        "a" * 65,
        "has space",
        'quote"d',
        "new\nline",
        "tab\tname",
        "x]\n[access.users]",
        "back\\slash",
        "unié",
        "a=b",
        "a#b",
        "include",
        "a/b",
        "a\x00b",
        ' "x" = "y"\n',
    ],
)
def test_bad_user_names_are_refused(name: str) -> None:
    with pytest.raises(RenderError) as exc:
        render_access_toml([user(1, name)])
    assert SECRET_A not in str(exc.value)


@pytest.mark.parametrize(
    "name", ["a", "a" * 64, "A.b_c-9", "_probe", "includes", "include2", "x.include"]
)
def test_good_user_names(name: str) -> None:
    doc = parse(render_access_toml([user(1, name)]).text)["access"]
    assert doc["users"] == {name: SECRET_A}


def test_a_user_named_include_would_be_an_include_directive_if_unquoted() -> None:
    """Why the name is refused, and why keys are quoted: no line may start with 'include'."""
    out = render_access_toml([user(1, "includes")])
    assert not any(ln.lstrip().startswith("include") for ln in out.text.split("\n"))
    assert '"includes" = ' in out.text


def test_duplicates_are_refused() -> None:
    with pytest.raises(RenderError, match="duplicate"):
        render_access_toml([user(1, "a"), user(2, "a")])
    with pytest.raises(RenderError, match="duplicate"):
        render_access_toml([user(1, "a"), user(1, "b")])


def test_integers_beyond_toml_range_are_refused() -> None:
    big = present(limits=Limits(data_quota_bytes=2**63))
    with pytest.raises(RenderError, match="data_quota_bytes"):
        render_access_toml([user(1, "a", state=big)])
    ok = present(limits=Limits(data_quota_bytes=2**63 - 1))
    doc = parse(render_access_toml([user(1, "a", state=ok)]).text)["access"]
    assert doc["user_data_quota"] == {"a": 2**63 - 1}
    for field in ("max_tcp_conns", "max_unique_ips", "rate_limit_up_bps", "rate_limit_down_bps"):
        with pytest.raises(RenderError, match=field):
            render_access_toml(
                [user(1, "a", state=present(limits=Limits.from_mapping({field: 2**63})))]
            )


def test_secrets_are_hidden_from_repr_and_errors() -> None:
    out = render_access_toml([user(1, "alice", state=present(SECRET_A))])
    assert SECRET_A in out.text
    assert SECRET_A not in repr(out)
    assert SECRET_A not in str(out)
    assert out.sha in repr(out)
    assert isinstance(out, RenderedAccess)
    with pytest.raises(RenderError) as exc:
        render_access_toml([user(1, "bad name", state=present(SECRET_A))])
    assert SECRET_A not in str(exc.value)
    assert SECRET_A not in repr(exc.value)
    tagged = present(limits=Limits(user_ad_tag=TAG))
    assert TAG not in repr(render_access_toml([user(1, "a", state=tagged)]))


def test_nothing_but_the_access_tables_is_ever_written() -> None:
    users = [user(i, f"u{i}", state=present(SECRET_C, expiration=i)) for i in range(1, 30)]
    text = render_access_toml(users).text
    assert set(re.findall(r"^\[(.+)\]$", text, re.M)) == {f"access.{t}" for t in EXPECTED_TABLES}
    assert "include" not in text
    assert "#" not in text


# --------------------------------------------------------------------------- both files together


def test_the_two_files_expand_into_one_document() -> None:
    root = render_node_config(FakeNode(client_mss="1200"), [], HUB, API_AUTH).root_toml
    access = render_access_toml(
        [user(1, "alice", state=present(expiration=5, limits=Limits(max_unique_ips=2)))]
    ).text
    verify_pair(root, access)
    merged = parse(access + root.split("\n", 1)[1])
    assert merged["access"]["users"] == {"alice": SECRET_A}
    assert merged["server"]["port"] == 443
    assert merged["censorship"]["tls_domain"] == "www.example.com"
    assert "include" not in merged


def test_verify_pair_catches_an_access_text_that_swallows_the_root() -> None:
    root = render_node_config(FakeNode(), [], HUB, API_AUTH).root_toml
    access = render_access_toml([]).text
    verify_pair(root, access)
    with pytest.raises(RenderError):
        verify_pair(root, access.replace("[access.user_max_unique_ips]\n", ""))
    with pytest.raises(RenderError):
        verify_pair("# c\n" + root, access)
    with pytest.raises(RenderError):
        verify_pair(root, "not toml [[[")
    # a root whose tables vanish into the access file: no [general] on its own
    with pytest.raises(RenderError):
        verify_pair('include = "access/access.toml"\nkey = 1\n', access)


def test_a_renderer_bug_that_changes_a_value_is_caught_by_the_reparse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The output is parsed back and compared with the input: a faulty writer cannot slip by."""
    import mtpanel.domain.node_render as module

    real = module.toml_string
    monkeypatch.setattr(module, "toml_string", lambda value: real(value.upper()))
    with pytest.raises(RenderError, match="differs"):
        render_access_toml([user(1, "alice", state=present(SECRET_A))])
