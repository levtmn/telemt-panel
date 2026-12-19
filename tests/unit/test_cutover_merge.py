"""``replace_access_tables``: the rollback merge into the node's ``.legacy`` file (12.4)."""

from __future__ import annotations

import pytest

from mtpanel.cutover.export_legacy import ExportUser, render_access_toml
from mtpanel.cutover.layout import ACCESS_TABLES, LayoutError, replace_access_tables
from tests.unit.test_cutover_support import LEGACY, SECRET, SECRET_2, SECRET_3, load

EXPORT = render_access_toml(
    [
        ExportUser("alice", SECRET, 1_782_852_000, True),
        ExportUser("carol", SECRET_3, None, False),
    ]
)


def test_tables_are_replaced_and_everything_else_is_kept() -> None:
    merged = replace_access_tables(LEGACY, EXPORT)
    data, old = load(merged), load(LEGACY)
    assert data["access"]["users"] == {"alice": SECRET, "carol": SECRET_3}
    assert data["access"]["user_enabled"] == {"carol": False}
    assert data["access"]["user_max_tcp_conns_global_each"] == 0
    for key in ("general", "server", "censorship"):
        assert data[key] == old[key]
    assert SECRET_2 not in merged  # bob was deleted in the panel
    assert "use_middle_proxy = true  # keep" in merged


def test_new_tables_take_the_place_of_the_first_old_one() -> None:
    merged = replace_access_tables(LEGACY, EXPORT)
    assert merged.index("[access]") < merged.index("[access.users]")


def test_stale_limit_tables_disappear() -> None:
    text = (
        LEGACY
        + '\n[access.user_max_tcp_conns]\nbob = 3\n[access.user_ad_tags]\nbob = "'
        + "a" * 32
        + '"\n'
    )
    data = load(replace_access_tables(text, EXPORT))["access"]
    assert "user_max_tcp_conns" not in data
    assert "user_ad_tags" not in data


def test_user_source_deny_is_kept() -> None:
    text = LEGACY + '\n[access.user_source_deny]\nalice = ["198.51.100.0/24"]\n'
    data = load(replace_access_tables(text, EXPORT))["access"]
    assert data["user_source_deny"] == {"alice": ["198.51.100.0/24"]}


def test_file_without_access_tables_gets_them_appended() -> None:
    text = "[server]\nport = 443\n"
    merged = replace_access_tables(text, EXPORT)
    assert merged.startswith("[server]\nport = 443\n")
    assert load(merged)["access"]["users"] == {"alice": SECRET, "carol": SECRET_3}


def test_no_trailing_newline_in_legacy() -> None:
    merged = replace_access_tables("[server]\nport = 443", EXPORT)
    assert load(merged)["server"] == {"port": 443}


def test_crlf_and_bom_are_kept() -> None:
    text = "﻿" + LEGACY.replace("\n", "\r\n")
    merged = replace_access_tables(text, EXPORT)
    assert merged.startswith("﻿")
    assert "\r\n" in merged
    assert "\n" not in merged.replace("\r\n", "")
    assert load(merged)["access"]["users"] == {"alice": SECRET, "carol": SECRET_3}


def test_idempotent() -> None:
    once = replace_access_tables(LEGACY, EXPORT)
    assert replace_access_tables(once, EXPORT) == once


def test_only_access_tables_may_be_in_the_export() -> None:
    with pytest.raises(LayoutError, match="eight"):
        replace_access_tables(LEGACY, EXPORT + "[server]\nport = 1\n")
    with pytest.raises(LayoutError, match="eight"):
        replace_access_tables(LEGACY, "[access.user_source_deny]\nalice = []\n")


def test_managed_layout_input_is_refused() -> None:
    with pytest.raises(LayoutError, match="include"):
        replace_access_tables('include = "access/access.toml"\n[server]\nport=1\n', EXPORT)


def test_all_eight_tables_replaceable() -> None:
    text = "".join(f"[access.{n}]\n" for n in ACCESS_TABLES) + "[server]\nport = 1\n"
    data = load(replace_access_tables(text, EXPORT))["access"]
    assert set(data) == {"users", "user_expirations", "user_enabled"}
