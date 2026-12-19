"""``mtpanel.cutover.layout``: the legacy file is split into root + access, verified."""

from __future__ import annotations

import tomllib

import pytest

from mtpanel.cutover.layout import (
    ACCESS_TABLES,
    INCLUDE_LINE,
    ApiSettings,
    LayoutError,
    plan_layout,
    split_legacy,
)
from tests.unit.test_cutover_support import (
    API,
    API_AUTH,
    HUB,
    LEGACY,
    SECRET,
    SECRET_2,
    declared,
    load,
    merged,
)


def test_include_is_the_first_line_exactly() -> None:
    root, _ = split_legacy(LEGACY)
    assert root.split("\n", 1)[0] == INCLUDE_LINE
    assert root.startswith('include = "access/access.toml"\n')


def test_the_eight_tables_are_exactly_the_design_set() -> None:
    assert set(ACCESS_TABLES) == {
        "users",
        "user_enabled",
        "user_expirations",
        "user_ad_tags",
        "user_max_tcp_conns",
        "user_data_quota",
        "user_rate_limits",
        "user_max_unique_ips",
    }
    assert len(ACCESS_TABLES) == 8


def test_access_file_declares_all_eight_tables_even_empty() -> None:
    _, access = split_legacy(LEGACY)
    tables = load(access)["access"]
    assert set(tables) == set(ACCESS_TABLES)
    assert tables["user_ad_tags"] == {}
    assert tables["users"] == {"alice": SECRET, "bob": SECRET_2}
    assert tables["user_enabled"] == {"bob": False}


def test_root_has_no_moved_table_and_keeps_scalars() -> None:
    root, _ = split_legacy(LEGACY)
    data = load(root)
    assert set(data["access"]) == {"user_max_tcp_conns_global_each"}
    assert SECRET not in root
    assert SECRET_2 not in root


def test_root_comments_and_order_are_preserved() -> None:
    root, _ = split_legacy(LEGACY)
    assert "# legacy telemt.toml (synthetic, shadow mode)" in root
    assert "use_middle_proxy = true  # keep" in root
    assert root.index("[general]") < root.index("[server]") < root.index("[censorship]")
    assert "# users" not in root  # attached comment travels with its table


def test_comments_attached_to_moved_tables_move_with_them() -> None:
    _, access = split_legacy(LEGACY)
    assert "# users\n[access.users]" in access
    assert "# expiries\n[access.user_expirations]" in access
    assert 'bob = "' + SECRET_2 + '"   # trailing comment' in access


def test_merge_equals_legacy_without_api_change() -> None:
    root, access = split_legacy(LEGACY)
    assert merged(root, access) == declared(load(LEGACY))


def test_api_edit_sets_exactly_the_intended_keys() -> None:
    root, access = split_legacy(LEGACY, api=API)
    expected = declared(load(LEGACY))
    expected["server"]["api"] = {
        "enabled": True,
        "listen": "0.0.0.0:9091",
        "whitelist": [f"{HUB}/32", "127.0.0.1/32"],
        "auth_header": API_AUTH,
        "read_only": False,
    }
    assert merged(root, access) == expected


def test_api_edit_keeps_other_comments() -> None:
    root, _ = split_legacy(LEGACY, api=API)
    assert "use_middle_proxy = true  # keep" in root
    assert "[[server.listeners]]" in root


def test_listeners_ports_domains_and_secrets_unchanged() -> None:
    root, access = split_legacy(LEGACY, api=API)
    m, old = merged(root, access), load(LEGACY)
    for key in ("general", "censorship", "server"):
        a, b = dict(m[key]), dict(old[key])
        a.pop("api", None)
        b.pop("api", None)
        assert a == b
    assert m["access"]["users"] == old["access"]["users"]


def test_api_table_missing_is_appended() -> None:
    text = LEGACY.replace(
        '[server.api]\nenabled = true\nlisten = "0.0.0.0:9091"   # shadow\n'
        'whitelist = ["127.0.0.1/32", "10.66.0.1/32"]\nauth_header = ""\n',
        "",
    )
    assert "server.api" not in text
    root, access = split_legacy(text, api=API)
    assert load(root)["server"]["api"]["auth_header"] == API_AUTH
    assert merged(root, access)["server"]["api"]["read_only"] is False


def test_api_keys_added_when_missing_from_existing_table() -> None:
    text = LEGACY.replace('auth_header = ""\n', "").replace("enabled = true\nlisten", "listen")
    root, _ = split_legacy(text, api=API)
    api = load(root)["server"]["api"]
    assert api["enabled"] is True
    assert api["auth_header"] == API_AUTH


def test_whitelist_is_replaced_by_hub_and_loopback_and_warns() -> None:
    text = LEGACY.replace('"10.66.0.1/32"]', '"10.66.0.1/32", "192.0.2.9/32"]')
    result = plan_layout(text, api=API)
    assert load(result.root_text)["server"]["api"]["whitelist"] == [f"{HUB}/32", "127.0.0.1/32"]
    assert any("whitelist" in w and "1 other entry" in w for w in result.warnings)


def test_read_only_true_becomes_false_with_warning() -> None:
    text = LEGACY.replace('auth_header = ""', 'auth_header = ""\nread_only = true')
    result = plan_layout(text, api=API)
    assert load(result.root_text)["server"]["api"]["read_only"] is False
    assert any("read_only" in w for w in result.warnings)


def test_admin_api_alias_is_edited_in_place() -> None:
    text = LEGACY.replace("[server.api]", "[server.admin_api]")
    root, access = split_legacy(text, api=API)
    data = load(root)
    assert "api" not in data["server"]
    assert data["server"]["admin_api"]["auth_header"] == API_AUTH
    assert merged(root, access)["server"]["admin_api"]["enabled"] is True


def test_missing_access_section_gives_all_tables_empty() -> None:
    text = "[server]\nport = 443\n[server.api]\nenabled = true\n"
    root, access = split_legacy(text, api=API)
    assert set(load(access)["access"]) == set(ACCESS_TABLES)
    assert all(v == {} for v in load(access)["access"].values())
    assert "access" not in load(root)


def test_no_trailing_newline_is_handled() -> None:
    text = LEGACY.rstrip("\n")
    root, access = split_legacy(text, api=API)
    assert root.endswith("\n")
    assert access.endswith("\n")
    assert merged(root, access)["access"]["users"]["bob"] == SECRET_2


def test_crlf_is_converted_and_reported() -> None:
    result = plan_layout(LEGACY.replace("\n", "\r\n"), api=API)
    assert "\r" not in result.root_text + result.access_text
    assert any("CRLF" in c for c in result.changes)


def test_bom_is_dropped_so_include_stays_first() -> None:
    result = plan_layout("﻿" + LEGACY, api=API)
    assert result.root_text.startswith(INCLUDE_LINE + "\n")
    assert any("byte order mark" in c for c in result.changes)


def test_lone_cr_refused() -> None:
    with pytest.raises(LayoutError, match="carriage return"):
        plan_layout("[server]\rport = 1\n")


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        ('include = "x.toml"\n[server]\nport = 1\n', "already has an `include`"),
        ("[server\nport = 1\n", "not valid TOML"),
        ("answer = 42\n", "does not look like a telemt config"),
        ('access = { users = { a = "x" } }\n[server]\nport=1\n', "inline table"),
        ('[server]\nport=1\n[access]\nusers = { a = "x" }\n', "access.users is written as"),
        ('[server]\nport=1\n[access]\nusers.a = "x"\n', "access.users is written as"),
        ('access.users.a = "x"\n[server]\nport=1\n', "dotted keys"),
        ('[server]\nport=1\n[[access.users]]\na = "x"\n', "array of tables"),
        ("[server]\nport=1\n[access]\nusers = 5\n", "access.users is written as"),
        ("access = 5\n[server]\nport=1\n", "inline table"),
        ("[server]\napi = { enabled = true }\n", "inline table"),
        ("[server]\napi.enabled = true\n", "inline table"),
        (
            "[server.api]\nenabled = true\n[server.admin_api]\nenabled = true\n",
            "both .server.api. and its",
        ),
    ],
)
def test_ambiguous_shapes_are_refused_with_a_clear_message(text: str, needle: str) -> None:
    with pytest.raises(LayoutError, match=needle):
        plan_layout(text, api=API)


def test_refusal_messages_never_quote_the_file() -> None:
    text = f'[server]\nport=1\n[access]\nusers = {{ alice = "{SECRET}" }}\n'
    with pytest.raises(LayoutError) as info:
        plan_layout(text, api=API)
    assert SECRET not in str(info.value)


def test_file_over_8_mib_is_refused() -> None:
    big = "[server]\nport = 1\n# " + "x" * (8 * 1024 * 1024) + "\n"
    with pytest.raises(LayoutError, match="8 MiB"):
        plan_layout(big)


def test_api_validation_hub_and_port() -> None:
    with pytest.raises(LayoutError, match="hub_awg_ip"):
        plan_layout(LEGACY, api=ApiSettings("x", "not-an-ip"))
    with pytest.raises(LayoutError, match="hub_awg_ip"):
        plan_layout(LEGACY, api=ApiSettings("x", "127.0.0.2"))
    with pytest.raises(LayoutError, match="port"):
        plan_layout(LEGACY, api=ApiSettings("x", HUB, 0))
    with pytest.raises(LayoutError, match="port"):
        plan_layout(LEGACY, api=ApiSettings("x", HUB, 65536))


@pytest.mark.parametrize("bad", ['a"b', "a\\b", "a\nb", "é"])
def test_unwritable_auth_header_is_refused(bad: str) -> None:
    with pytest.raises(LayoutError, match="cannot be written"):
        plan_layout(LEGACY, api=ApiSettings(bad, HUB))


def test_user_source_deny_and_scalars_stay_in_root_with_warnings() -> None:
    text = LEGACY + '\n[access.user_source_deny]\nalice = ["198.51.100.0/24"]\n'
    result = plan_layout(text, api=API)
    data = load(result.root_text)
    assert data["access"]["user_source_deny"] == {"alice": ["198.51.100.0/24"]}
    assert any("user_source_deny" in w for w in result.warnings)
    assert any("user_max_tcp_conns_global_each" in w for w in result.warnings)
    assert merged(result.root_text, result.access_text)["access"]["user_source_deny"]


def test_sub_table_of_an_access_table_moves_with_it() -> None:
    text = LEGACY + "\n[access.user_rate_limits]\n[access.user_rate_limits.alice]\nup_bps = 5\n"
    root, access = split_legacy(text)
    assert load(access)["access"]["user_rate_limits"] == {"alice": {"up_bps": 5}}
    assert "up_bps" not in root


def test_access_table_order_in_file_does_not_matter() -> None:
    text = (
        "[access.user_expirations]\n"
        'alice = "2026-06-30T20:59:00Z"\n'
        "[server]\nport = 443\n"
        f'[access.users]\nalice = "{SECRET}"\n'
    )
    root, access = split_legacy(text)
    assert merged(root, access) == {
        **load(text),
        "access": {
            **{n: {} for n in ACCESS_TABLES},
            "users": {"alice": SECRET},
            "user_expirations": {"alice": "2026-06-30T20:59:00Z"},
        },
    }


def test_path_warnings_for_relative_and_foreign_paths() -> None:
    text = LEGACY.replace(
        'tls_domain = "a.example.com"',
        'tls_domain = "a.example.com"\ntls_front_dir = "tlsfront"\ncache_path = "/srv/x"\n'
        'ok_dir = "/var/lib/telemt/y"',
    )
    result = plan_layout(text, api=API)
    joined = "\n".join(result.warnings)
    assert "censorship.tls_front_dir is a relative path" in joined
    assert "censorship.cache_path is an absolute path outside" in joined
    assert "ok_dir" not in joined


def test_users_count_and_no_secret_in_changes_or_warnings() -> None:
    result = plan_layout(LEGACY, api=API)
    assert result.users == 2
    blob = "\n".join(result.changes + result.warnings)
    assert SECRET not in blob
    assert API_AUTH not in blob


def test_api_settings_repr_hides_the_header() -> None:
    assert API_AUTH not in repr(API)


def test_idempotent_second_split_is_refused_as_managed_layout() -> None:
    root, _ = split_legacy(LEGACY, api=API)
    with pytest.raises(LayoutError, match="include"):
        plan_layout(root, api=API)


def test_root_parses_with_tomllib_and_tomlkit() -> None:
    import tomlkit

    root, access = split_legacy(LEGACY, api=API)
    tomllib.loads(root)
    tomlkit.parse(root)
    tomlkit.parse(access)
