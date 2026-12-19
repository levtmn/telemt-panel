"""``patch_telemt_toml`` on unusual but valid files: line endings, BOM, quoting, scale, secrets."""

from __future__ import annotations

import re
from typing import Any

import pytest

from mtpanel.shadow.patch import ShadowPatchError
from tests.unit.test_shadow_support import (
    LEGACY,
    LEGACY_PATCHED,
    MIRROR,
    SECRET,
    SECRET_2,
    load,
    patch,
)


def crlf(text: str) -> str:
    return text.replace("\n", "\r\n")


# ---------------------------------------------------------------------------
# Line endings, BOM, final newline
# ---------------------------------------------------------------------------


def test_crlf_file_gets_crlf_in_every_inserted_line() -> None:
    r = patch(crlf(LEGACY), (MIRROR,))
    assert "\n" not in r.new_text.replace("\r\n", "")
    assert r.new_text.count("\r\n") > crlf(LEGACY).count("\r\n")
    assert patch(r.new_text, (MIRROR,)).changes == []
    assert load(r.new_text)["server"]["listeners"][1]["port"] == 8443


def test_crlf_patch_equals_the_lf_patch_with_converted_endings() -> None:
    lf = patch(LEGACY, (MIRROR,)).new_text
    assert patch(crlf(LEGACY), (MIRROR,)).new_text == crlf(lf)


def test_mixed_line_endings_use_lf_for_new_lines_and_keep_the_old_ones() -> None:
    text = LEGACY.replace('alice = "', 'alice = "', 1).replace("\n[censorship]", "\r\n[censorship]")
    r = patch(text, (MIRROR,))
    assert "\r\n[censorship]" in r.new_text
    assert load(r.new_text)["censorship"]["tls_domain"] == "a.example.com"


def test_bom_is_kept_and_reported() -> None:
    r = patch("﻿" + LEGACY)
    assert r.new_text == "﻿" + LEGACY_PATCHED
    assert any("BOM" in w for w in r.warnings)
    assert patch(r.new_text).changes == []
    assert r.old_sha256 != patch(LEGACY).old_sha256


def test_file_without_a_final_newline() -> None:
    text = LEGACY.rstrip("\n")
    r = patch(text, (MIRROR,))
    assert 'alice = "2026-06-30T20:59:00Z"\n\n# mtpanel shadow mode' in r.new_text
    assert load(r.new_text)["access"]["user_expirations"] == {"alice": "2026-06-30T20:59:00Z"}
    assert patch(r.new_text, (MIRROR,)).changes == []


def test_last_table_is_the_api_and_the_file_has_no_final_newline() -> None:
    text = "[general]\nx = 1\n\n[server.api]\nenabled = true"
    r = patch(text)
    assert load(r.new_text)["server"]["api"]["whitelist"] == ["127.0.0.1/32", "10.66.0.1/32"]
    assert patch(r.new_text).changes == []


def test_last_listener_block_is_last_in_a_file_without_a_final_newline() -> None:
    text = '[server.api]\nenabled = true\n[[server.listeners]]\nip = "0.0.0.0"\nport = 443'
    r = patch(text, (MIRROR,))
    assert [li["port"] for li in load(r.new_text)["server"]["listeners"]] == [443, 8443]
    assert patch(r.new_text, (MIRROR,)).changes == []


def test_blank_line_before_the_added_banner_is_not_doubled() -> None:
    r = patch("[general]\nx = 1\n\n")
    assert "\n\n\n" not in r.new_text


# ---------------------------------------------------------------------------
# Spelling of keys, values, comments
# ---------------------------------------------------------------------------


def test_quoted_and_spaced_keys_and_headers_are_understood() -> None:
    text = (
        '[ "server" . "api" ]\n"enabled" = false\n\'listen\'   =   "127.0.0.1:9091"\n'
        '[ general . links ]\n show = "*"\n'
    )
    r = patch(text)
    data = load(r.new_text)
    assert data["server"]["api"]["enabled"] is True
    assert data["server"]["api"]["listen"] == "0.0.0.0:9091"
    assert data["general"]["links"]["show"] == []
    assert r.new_text.count('[ "server" . "api" ]') == 1


def test_inline_tables_and_multiline_strings_elsewhere_are_untouched() -> None:
    text = (
        "[server.api]\nenabled = true\n\n[access.user_rate_limits]\n"
        "alice = { up_bps = 1000, down_bps = 2000 }\n\n[general]\n"
        "motd = \"\"\"\n[server.api]\nwhitelist = []\n\"\"\"\nnote = '''\n[general.links]\n'''\n"
    )
    r = patch(text)
    data = load(r.new_text)
    assert data["access"]["user_rate_limits"]["alice"] == {"up_bps": 1000, "down_bps": 2000}
    assert data["general"]["motd"] == "[server.api]\nwhitelist = []\n"
    assert data["general"]["note"] == "[general.links]\n"
    assert "alice = { up_bps = 1000, down_bps = 2000 }\n" in r.new_text
    assert data["server"]["api"]["whitelist"] == ["127.0.0.1/32", "10.66.0.1/32"]


def test_datetimes_with_a_space_and_nested_arrays_are_scanned() -> None:
    text = (
        "[access.user_expirations]\nalice = 2026-06-30 20:59:00Z # when\n"
        '[access]\nmatrix = [[1, 2], [3, "a]b"]]\n[server.api]\nenabled = true\n'
    )
    r = patch(text)
    data = load(r.new_text)
    assert data["access"]["matrix"] == [[1, 2], [3, "a]b"]]
    assert "alice = 2026-06-30 20:59:00Z # when\n" in r.new_text


def test_a_header_inside_a_comment_or_string_is_not_a_header() -> None:
    text = (
        '# [server.api]\n[general]\nx = "[server.api]"  # [general.links]\n'
        "[server.api]\nenabled = true\n"
    )
    r = patch(text)
    assert load(r.new_text)["server"]["api"]["listen"] == "0.0.0.0:9091"
    assert r.new_text.count("[server.api]") == 3  # comment, string, header


def test_unicode_in_comments_and_values_is_preserved() -> None:
    text = '# заметка: проверка\n[general]\nname = "тест"\n[server.api]\nenabled = true\n'
    r = patch(text)
    assert r.new_text.startswith(text[: text.index("[server.api]")])
    assert load(r.new_text)["general"]["name"] == "тест"


def test_tables_in_an_unusual_order_and_api_before_server() -> None:
    text = (
        '[access.users]\nalice = "' + SECRET + '"\n[server.api]\nenabled = true\n'
        '[general.links]\nshow = "*"\n[server]\nport = 443\n'
    )
    r = patch(text, (MIRROR,))
    server = load(r.new_text)["server"]
    assert server["api"]["listen"] == "0.0.0.0:9091"
    assert server["proxy_protocol_trusted_cidrs"] == [f"{MIRROR}/32"]
    assert patch(r.new_text, (MIRROR,)).changes == []


def test_api_table_with_only_a_header() -> None:
    r = patch("[server.api]\n[censorship]\nx = 1\n")
    api = load(r.new_text)["server"]["api"]
    assert api == {
        "enabled": True,
        "listen": "0.0.0.0:9091",
        "whitelist": ["127.0.0.1/32", "10.66.0.1/32"],
        "auth_header": "",
    }
    assert (
        r.new_text.index("[server.api]")
        < r.new_text.index("enabled = true")
        < r.new_text.index("[censorship]")
    )


def test_api_sub_table_header_does_not_break_the_appended_table() -> None:
    r = patch("[general]\nx = 1\n[server.api.extra]\ny = 1\n")
    assert load(r.new_text)["server"]["api"]["extra"] == {"y": 1}
    assert load(r.new_text)["server"]["api"]["enabled"] is True


# ---------------------------------------------------------------------------
# Layouts the editor refuses (and does not need to touch)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "server = { port = 443, api = { enabled = true } }\n",
        "[server]\napi = { enabled = true }\n",
        "[server]\napi.enabled = true\n",
        "server.api.enabled = true\n",
        '[general]\nlinks = { show = "*" }\n',
        '[general]\nlinks.show = "*"\n',
    ],
)
def test_inline_or_dotted_definition_of_a_managed_table_is_refused(text: str) -> None:
    with pytest.raises(ShadowPatchError, match="inline table, a static array or with dotted keys"):
        patch(text)


def test_static_array_of_listeners_is_refused_only_when_mirrors_need_it() -> None:
    text = '[server]\nlisteners = [{ ip = "0.0.0.0", port = 443 }]\n[server.api]\nenabled = true\n'
    patch(text)
    with pytest.raises(ShadowPatchError, match=r"regular \[\[server.listeners\]\]"):
        patch(text, (MIRROR,))


def test_inline_server_table_is_refused_only_when_mirrors_need_it() -> None:
    text = "[general]\nx = 1\n"
    patch(text)
    with pytest.raises(ShadowPatchError):
        patch("server = { port = 443 }\n[general]\nx = 1\n", (MIRROR,))


def test_dotted_keys_in_unmanaged_tables_are_fine() -> None:
    text = "[general]\nmodes.tls = true\nmodes.classic = false\n[server.api]\nenabled = true\n"
    r = patch(text)
    assert load(r.new_text)["general"]["modes"] == {"tls": True, "classic": False}
    assert "modes.tls = true\nmodes.classic = false\n" in r.new_text


# ---------------------------------------------------------------------------
# Scale and secrets
# ---------------------------------------------------------------------------


def big_file(users: int) -> str:
    rows = "\n".join(f'user{i:04d} = "{i:032x}"' for i in range(users))
    exp = "\n".join(f'user{i:04d} = "2026-12-31T20:59:00Z"' for i in range(users))
    return (
        LEGACY.split("[access.users]")[0]
        + f"[access.users]\n{rows}\n\n[access.user_expirations]\n{exp}\n"
    )


def test_a_thousand_users_are_preserved_line_for_line() -> None:
    text = big_file(1000)
    r = patch(text, (MIRROR,))
    old_lines = text.splitlines()
    new_lines = r.new_text.splitlines()
    for marker in ("[access.users]", "user0999", "[access.user_expirations]"):
        assert marker in " ".join(new_lines)
    users = [ln for ln in old_lines if ln.startswith("user")]
    assert [ln for ln in new_lines if ln.startswith("user")] == users
    assert load(r.new_text)["access"]["users"] == load(text)["access"]["users"]
    assert patch(r.new_text, (MIRROR,)).changes == []


def test_secrets_never_appear_in_changes_or_warnings() -> None:
    text = LEGACY + f'\n[access.user_ad_tags]\nalice = "{SECRET_2}"\n'
    r = patch(text, (MIRROR,))
    blob = " ".join(r.changes + r.warnings)
    assert SECRET not in blob
    assert SECRET_2 not in blob
    assert not re.search(r"[0-9a-f]{32}", blob)


@pytest.mark.parametrize(
    "text",
    [
        f'[server.api]\nauth_header = "{SECRET}"\n',
        f'[server.api]\nenabled = "{SECRET}"\n',
        f'[access.users]\nalice = "{SECRET}"\nalice = "{SECRET_2}"\n',
        f'[server.api]\nwhitelist = ["{SECRET}"]\n',
        f'[server.api]\nlisten = "{SECRET}"\n',
    ],
)
def test_refusals_never_quote_the_file(text: str) -> None:
    with pytest.raises(ShadowPatchError) as exc:
        patch(text)
    assert SECRET not in str(exc.value)
    assert SECRET_2 not in str(exc.value)


def test_result_types() -> None:
    r = patch(LEGACY)
    assert isinstance(r.changes, list)
    assert isinstance(r.warnings, list)
    assert len(r.old_sha256) == len(r.new_sha256) == 64
    data: dict[str, Any] = load(r.new_text)
    assert data["censorship"]["tls_domain"] == "a.example.com"


# ---------------------------------------------------------------------------
# Scanner corner cases (each one pins a branch of the lexer)
# ---------------------------------------------------------------------------


def test_multiline_string_ending_in_quotes() -> None:
    text = 'x = """a"""\ny = """b"""""\nz = \'\'\'c\'\'\'\'\'\n[server.api]\nenabled = true\n'
    r = patch(text)
    data = load(r.new_text)
    assert (data["x"], data["y"], data["z"]) == ("a", 'b""', "c''")
    assert data["server"]["api"]["listen"] == "0.0.0.0:9091"
    assert 'y = """b"""""\n' in r.new_text


def test_escaped_quotes_inside_multiline_and_single_line_strings() -> None:
    text = (
        's = """say \\"""hi\\""" now"""\n'
        't = "a\\"]#b"\n'
        'u = ["x\\"]", "y"]\n'
        "[server.api]\nenabled = true\n"
    )
    r = patch(text)
    data = load(r.new_text)
    assert data["s"] == 'say """hi""" now'
    assert data["t"] == 'a"]#b'
    assert data["u"] == ['x"]', "y"]
    assert data["server"]["api"]["whitelist"] == ["127.0.0.1/32", "10.66.0.1/32"]


def test_literal_string_with_a_backslash_is_not_an_escape() -> None:
    r = patch("p = 'C:\\dir\\'\n[server.api]\nenabled = true\n")
    assert load(r.new_text)["p"] == "C:\\dir\\"


def test_datetimes_with_a_space_inside_arrays_and_inline_tables() -> None:
    text = (
        "a = [2026-06-30 20:59:00Z, 2026-07-01 20:59:00Z]\n"
        "b = { when = 2026-06-30 20:59:00Z, n = 1 }\n"
        "[server.api]\nenabled = true\n"
    )
    data = load(patch(text).new_text)
    assert len(data["a"]) == 2
    assert data["b"]["n"] == 1


def test_nested_inline_tables_and_arrays_of_inline_tables() -> None:
    text = (
        'a = [{ x = [1, 2], y = { z = "}" } }, { x = [] }]\n'
        "b = { c = { d = [ { e = 1 } ] } } # trailing\n"
        "[server.api]\nenabled = true\n"
    )
    r = patch(text)
    assert load(r.new_text)["a"][0]["y"]["z"] == "}"
    assert "b = { c = { d = [ { e = 1 } ] } } # trailing\n" in r.new_text


def test_keys_with_dots_in_quotes_and_dotted_keys_are_not_confused_with_tables() -> None:
    text = '[general]\n"a.b" = 1\nc.d = 2\n[server."api"]\nenabled = false\n'
    r = patch(text)
    data = load(r.new_text)
    assert data["general"] == {"a.b": 1, "c": {"d": 2}, "links": {"show": []}}
    assert data["server"]["api"]["enabled"] is True


def test_a_dotted_key_named_like_a_managed_table_below_another_table_is_refused() -> None:
    with pytest.raises(ShadowPatchError, match="dotted keys"):
        patch("[server]\nport = 1\napi.enabled = true\n")


def test_value_without_final_newline_inside_an_array_table() -> None:
    r = patch('[[server.listeners]]\nip = "0.0.0.0"\nport = 443', (MIRROR,))
    assert [li["port"] for li in load(r.new_text)["server"]["listeners"]] == [443, 8443]
