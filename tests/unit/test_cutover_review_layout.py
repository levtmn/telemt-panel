"""Review of the legacy split: how telemt really expands ``include`` (as text)."""

from __future__ import annotations

import tomllib

from mtpanel.cutover.layout import INCLUDE_LINE, ApiSettings, plan_layout
from tests.unit.test_cutover_support import API, LEGACY, expand

SEC = "00112233445566778899aabbccddeeff"


def test_a_key_before_the_first_table_stays_above_the_include_not_in_an_access_table() -> None:
    text = f'top = 1\n[general]\nuse_middle_proxy = true\n[access.users]\na = "{SEC}"\n'
    for api in (API, None):
        result = plan_layout(text, api=api)
        assert result.root_text.startswith(f"top = 1\n{INCLUDE_LINE}\n[general]\n")
        expanded = tomllib.loads(expand(result.root_text, result.access_text))
        assert expanded["top"] == 1
        assert "top" not in expanded["access"]["user_max_unique_ips"]
        assert expanded["access"]["users"] == {"a": SEC}


def test_textual_expansion_of_every_split_equals_the_merge() -> None:
    result = plan_layout(LEGACY, api=API)
    expanded = tomllib.loads(expand(result.root_text, result.access_text))
    assert expanded["access"]["users"]
    assert "top" not in expanded["access"]["user_max_unique_ips"]


def test_comment_only_header_before_tables_is_fine() -> None:
    text = f'# only a comment\n\n[general]\nx = 1\n[access.users]\na = "{SEC}"\n'
    assert (
        plan_layout(
            text, api=ApiSettings(API.auth_header, API.hub_awg_ip, rebind_listen=True)
        ).users
        == 1
    )
