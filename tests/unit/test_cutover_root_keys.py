"""Top-level keys before the first table (``show_link = []`` on every real node).

telemt expands ``include`` as TEXT, so a root key written after the include line would land in the
last table of ``access.toml``. The generator therefore writes such keys ABOVE the include line.
"""

from __future__ import annotations

import tomllib

import pytest

from mtpanel.cutover.layout import INCLUDE_LINE, ApiSettings, LayoutError, plan_layout
from tests.unit.test_cutover_support import API_AUTH, HUB, SECRET, SECRET_2, expand

API = ApiSettings(auth_header=API_AUTH, hub_awg_ip=HUB, port=9091, rebind_listen=True)

BODY = f"""[general]
use_middle_proxy = true
log_level = "normal"

[server]
port = 443

[server.api]
enabled = true
listen = "0.0.0.0:9091"
whitelist = ["10.66.0.1/32"]

[[server.listeners]]
ip = "0.0.0.0"
port = 443

[censorship]
tls_domain = "a.example.com"
mask = true
mask_host = "127.0.0.1"
mask_port = 8447

[access]
user_max_tcp_conns_global_each = 0

[access.users]
alice = "{SECRET}"
bob = "{SECRET_2}"

[access.user_expirations]
alice = "2026-06-30T20:59:00Z"
"""

#: The positions of `show_link = []` on the real nodes (control line 1, node-b line 4,
#: node-a line 6; node-c had it removed by hand).
CONTROL = "show_link = []\n" + BODY
NODE_B = "# /etc/telemt.toml (node-b)\n# edited by hand\n\nshow_link = []\n\n" + BODY
NODE_A = "# /etc/telemt.toml\n#\n# node-a\n\n# link display\nshow_link = []   # none\n\n" + BODY
BETWEEN = "# one\nshow_link = []\n# two\n# three\n\n" + BODY


def lines_of(text: str) -> list[str]:
    return text.splitlines()


def check(text: str, api: ApiSettings | None = API) -> tuple[str, str]:
    """Plan the split and verify it with the textual include model; returns (root, access)."""
    result = plan_layout(text, api=api)
    expanded = tomllib.loads(expand(result.root_text, result.access_text))
    legacy = tomllib.loads(text)
    # the keys are at the root, not in an access table
    assert expanded["show_link"] == []
    assert all(
        "show_link" not in table for table in expanded["access"].values() if isinstance(table, dict)
    )
    for name, value in legacy["access"].items():
        assert expanded["access"][name] == value
    for key in ("general", "censorship", "show_link"):
        assert expanded[key] == legacy[key]
    assert expanded["server"]["listeners"] == legacy["server"]["listeners"]
    assert tomllib.loads(result.access_text)["access"].keys() >= {"users"}
    return result.root_text, result.access_text


@pytest.mark.parametrize(
    ("name", "text"),
    [("control", CONTROL), ("node-b", NODE_B), ("node-a", NODE_A), ("between", BETWEEN)],
    ids=["control", "node-b", "node-a", "between"],
)
@pytest.mark.parametrize("api", [API, None], ids=["with-api", "split-only"])
def test_the_real_node_shapes_split_with_the_key_above_the_include(
    name: str, text: str, api: ApiSettings | None
) -> None:
    root, _access = check(text, api)
    lines = lines_of(root)
    at = lines.index(INCLUDE_LINE)
    assert lines.count(INCLUDE_LINE) == 1
    assert "show_link = []" in lines[:at] or any(
        line.startswith("show_link = []") for line in lines[:at]
    )
    # nothing but comments, blank lines and the key above the include line
    above = [line for line in lines[:at] if line.strip() and not line.lstrip().startswith("#")]
    assert [line.split("#")[0].strip() for line in above] == ["show_link = []"]
    # a table header never precedes the include line
    assert not any(line.startswith("[") for line in lines[:at])
    # after the include line come comments, blank lines and then the first table
    after = [line for line in lines[at + 1 :] if line.strip() and not line.startswith("#")]
    assert after[0].startswith("[")


def test_the_key_line_is_copied_byte_for_byte_with_its_comment() -> None:
    root, _ = check(NODE_A)
    assert "show_link = []   # none\n" + INCLUDE_LINE + "\n" in root
    root, _ = check(CONTROL)
    assert root.startswith("show_link = []\n" + INCLUDE_LINE + "\n")


def test_a_file_without_root_keys_still_starts_with_the_include_line() -> None:
    root, _ = plan_layout("# comment only\n\n" + BODY, api=API).root_text, None
    assert root.startswith(INCLUDE_LINE + "\n")
    assert root.split("\n", 3)[1:3] == ["# comment only", ""]


def test_every_other_line_of_the_root_file_is_unchanged_and_in_order() -> None:
    root = plan_layout(CONTROL, api=None).root_text
    new = [line for line in root.splitlines() if line.strip() and line != INCLUDE_LINE]
    old = iter(line for line in CONTROL.splitlines() if line.strip())
    assert all(any(line == o for o in old) for line in new)  # a subsequence of the old file
    # only the access tables left the file; the scalar `[access]` key stays
    assert "[access]" in new
    assert "user_max_tcp_conns_global_each = 0" in new
    assert not any(line.startswith(("alice =", "bob =", "[access.")) for line in new)


def test_several_keys_multiline_values_quoted_keys_and_comments_in_between() -> None:
    text = (
        '# head\n"quoted key" = 1\nshow_link = [\n  "a",  # first\n  "b",\n]\n'
        "# note about flag\nflag = true  # why\n\n" + BODY
    )
    result = plan_layout(text, api=API)
    lines = result.root_text.split("\n")
    at = lines.index(INCLUDE_LINE)
    assert "\n".join(lines[:at]) == (
        '# head\n"quoted key" = 1\nshow_link = [\n  "a",  # first\n  "b",\n]\n'
        "# note about flag\nflag = true  # why"
    )
    expanded = tomllib.loads(expand(result.root_text, result.access_text))
    assert expanded["quoted key"] == 1
    assert expanded["show_link"] == ["a", "b"]
    assert expanded["flag"] is True
    assert expanded["access"]["users"] == {"alice": SECRET, "bob": SECRET_2}
    assert any("2 top-level keys" in c or "3 top-level keys" in c for c in result.changes)


def test_a_root_key_and_no_blank_line_before_the_first_table() -> None:
    text = "k = 1\n" + BODY.lstrip()
    root = plan_layout(text, api=API).root_text
    assert root.startswith(f"k = 1\n{INCLUDE_LINE}\n[general]\n")


def test_a_file_that_ends_with_root_keys_only_before_the_access_tables() -> None:
    text = f'x = 1\n[general]\nuse_middle_proxy = true\n[access.users]\na = "{SECRET}"\n'
    result = plan_layout(text, api=API)
    expanded = tomllib.loads(expand(result.root_text, result.access_text))
    assert expanded["x"] == 1
    assert expanded["access"]["users"] == {"a": SECRET}


@pytest.mark.parametrize(
    ("snippet", "name", "kind"),
    [
        ("server.port = 443\n", "server.port", "dotted"),
        ('a.b.c = "x"\n', "a.b.c", "dotted"),
        ("modes = { classic = false }\n", "modes", "inline"),
    ],
)
def test_keys_that_are_not_plain_are_still_refused_with_a_clear_message(
    snippet: str, name: str, kind: str
) -> None:
    text = (
        snippet + "\n[general]\nuse_middle_proxy = true\n\n[access.users]\n" + f'u = "{SECRET}"\n'
    )
    for api in (API, None):
        with pytest.raises(LayoutError) as info:
            plan_layout(text, api=api)
        message = str(info.value)
        assert f"`{name}`" in message
        assert "before the first [table]" in message
        assert SECRET not in message
        assert ("dotted" if kind == "dotted" else "inline table") in message


def test_the_values_of_refused_keys_do_not_appear_in_the_message() -> None:
    text = f'token.value = "{SECRET}"\n[general]\nuse_middle_proxy = true\n'
    with pytest.raises(LayoutError) as info:
        plan_layout(text, api=API)
    assert SECRET not in str(info.value)


def test_an_inline_table_inside_an_array_is_a_plain_value() -> None:
    text = "rows = [{ a = 1 }, { a = 2 }]\n" + BODY
    result = plan_layout(text, api=API)
    expanded = tomllib.loads(expand(result.root_text, result.access_text))
    assert expanded["rows"] == [{"a": 1}, {"a": 2}]


def test_the_include_line_stays_unique_and_comment_free() -> None:
    for text in (CONTROL, NODE_B, NODE_A, BETWEEN):
        root = plan_layout(text, api=API).root_text
        include_lines = [line for line in root.split("\n") if line.strip().startswith("include")]
        assert include_lines == [INCLUDE_LINE]


def test_a_legacy_file_with_its_own_include_is_still_refused() -> None:
    with pytest.raises(LayoutError, match="already has an `include`"):
        plan_layout('include = "x.toml"\n' + BODY, api=API)
