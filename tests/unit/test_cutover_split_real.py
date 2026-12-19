"""The include split on a realistic file: the root keeps every non-access byte (diff test)."""

from __future__ import annotations

import difflib
import tomllib

import pytest

from mtpanel.cutover.layout import ACCESS_TABLES, INCLUDE_LINE, ApiSettings, plan_layout
from tests.unit.test_cutover_support import API_AUTH
from tests.unit.test_cutover_support_real import NODE_C_TOML, NODE_TUNNEL_IP, PANEL_TUNNEL_IP

API = ApiSettings(auth_header=API_AUTH, hub_awg_ip=PANEL_TUNNEL_IP, port=9091)


def api_range(lines: list[str]) -> range:
    start = lines.index("[server.api]")
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("["))
    return range(start, end)


def opcodes(old: str, new: str) -> list[tuple[str, int, int, int, int]]:
    a, b = old.splitlines(), new.splitlines()
    return difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()


def split_ops(
    text: str, api: ApiSettings | None
) -> tuple[list[str], list[str], str, list[tuple[str, int, int, int, int]]]:
    result = plan_layout(text, api=api)
    old_lines = text.splitlines()
    ops = [op for op in opcodes(text, result.root_text) if op[0] != "equal"]
    return old_lines, result.root_text.splitlines(), result.access_text, ops


def test_without_api_edits_the_root_only_loses_the_access_tables_and_gains_the_include() -> None:
    old_lines, new_lines, access_text, ops = split_ops(NODE_C_TOML, None)
    assert new_lines[0] == INCLUDE_LINE
    first, *rest = ops
    assert first[0] == "insert"
    assert first[1] == 0
    assert new_lines[first[3] : first[4]] == [INCLUDE_LINE]
    deleted: list[str] = []
    for tag, a1, a2, _b1, _b2 in rest:
        assert tag == "delete", tag
        deleted += old_lines[a1:a2]
    # what was cut out is exactly the eight access tables of the old file ...
    cut = tomllib.loads("\n".join(deleted))
    old = tomllib.loads(NODE_C_TOML)
    assert cut == {"access": {k: v for k, v in old["access"].items() if k in ACCESS_TABLES}}
    # ... and the new access file holds them (all eight declared)
    assert set(tomllib.loads(access_text)["access"]) == set(ACCESS_TABLES)
    # every other line is untouched and in order
    kept = [line for i, line in enumerate(old_lines) if not _deleted(i, rest)]
    assert new_lines[1:] == kept


def _deleted(index: int, ops: list[tuple[str, int, int, int, int]]) -> bool:
    return any(a1 <= index < a2 for _tag, a1, a2, _b1, _b2 in ops)


def test_with_api_only_the_api_table_changes_besides_the_cut() -> None:
    old_lines, _new, _access, ops = split_ops(NODE_C_TOML, API)
    inside = api_range(old_lines)
    cut = [op for op in ops if op[0] == "delete"]
    edits = [
        op for op in ops if op[0] not in ("delete",) and not (op[0] == "insert" and op[1] == 0)
    ]
    assert edits, "the API table must change"
    for _tag, a1, a2, _b1, _b2 in edits:
        assert a1 in inside or a1 == inside.stop, (a1, a2)  # inside [server.api]
        assert a2 <= inside.stop
    for _tag, a1, _a2, _b1, _b2 in cut:
        assert a1 not in inside


def test_the_api_edit_changes_values_in_place_and_keeps_comments_and_other_keys() -> None:
    result = plan_layout(NODE_C_TOML, api=API)
    lines = result.root_text.splitlines()
    wl = f'whitelist = ["10.99.3.222/32", "127.0.0.1/32", "{NODE_TUNNEL_IP}/32"]   # the panel only'
    assert wl in lines
    assert "read_only = false" in lines
    assert f'auth_header = "{API_AUTH}"' in lines  # carried over unchanged
    assert f'listen = "{NODE_TUNNEL_IP}:9091"' in lines  # kept, not rebound
    assert all("auth_header" not in change for change in result.changes), (
        "an unchanged key is not a change"
    )


@pytest.mark.parametrize("api", [None, API], ids=["split-only", "with-api"])
def test_mask_tls_and_colour_keys_and_the_inline_table_stay_byte_for_byte(
    api: ApiSettings | None,
) -> None:
    root = plan_layout(NODE_C_TOML, api=api).root_text.splitlines()
    for line in NODE_C_TOML.splitlines():
        if line.split(" =")[0] in {
            "mask",
            "mask_host",
            "mask_port",
            "tls_domain",
            "tls_domains",
            "disable_colors",
            "modes",
            "use_middle_proxy",
        }:
            assert line in root, line


def test_the_merged_view_equals_the_old_file_except_the_api_keys() -> None:
    result = plan_layout(NODE_C_TOML, api=API)
    # telemt expands the include as text: access file first, then the rest of the root
    merged = tomllib.loads(result.access_text + "\n" + result.root_text.partition("\n")[2])
    old = tomllib.loads(NODE_C_TOML)
    assert merged["server"]["api"]["read_only"] is False
    for table in ("general", "censorship", "network", "timeouts"):
        assert merged[table] == old[table]
    assert merged["access"]["users"] == old["access"]["users"]
    assert merged["server"]["listeners"] == old["server"]["listeners"]


def test_the_default_keeps_the_line_and_whitelists_the_node_address() -> None:
    result = plan_layout(NODE_C_TOML, api=API)
    assert f'listen = "{NODE_TUNNEL_IP}:9091"' in result.root_text.splitlines()
    assert result.api_host == NODE_TUNNEL_IP
    assert tomllib.loads(result.root_text)["server"]["api"]["whitelist"] == [
        f"{PANEL_TUNNEL_IP}/32",
        "127.0.0.1/32",
        f"{NODE_TUNNEL_IP}/32",
    ]
    assert not any("listen changed" in w for w in result.warnings)


def test_rebind_listen_binds_the_wildcard_and_probes_loopback() -> None:
    api = ApiSettings(
        auth_header=API_AUTH, hub_awg_ip=PANEL_TUNNEL_IP, port=9091, rebind_listen=True
    )
    result = plan_layout(NODE_C_TOML, api=api)
    assert 'listen = "0.0.0.0:9091"' in result.root_text.splitlines()
    assert result.api_host == "127.0.0.1"
    assert tomllib.loads(result.root_text)["server"]["api"]["whitelist"] == [
        f"{PANEL_TUNNEL_IP}/32",
        "127.0.0.1/32",
    ]
    assert any("listen changed" in w for w in result.warnings)


@pytest.mark.parametrize(
    ("listen", "host"),
    [("0.0.0.0:9091", "127.0.0.1"), ("127.0.0.1:9091", "127.0.0.1"), ("[::]:9091", "127.0.0.1")],
)
def test_the_default_on_a_wildcard_or_loopback_probes_loopback(listen: str, host: str) -> None:
    text = NODE_C_TOML.replace(f'"{NODE_TUNNEL_IP}:9091"', f'"{listen}"')
    result = plan_layout(text, api=API)
    assert result.api_host == host
    assert tomllib.loads(result.root_text)["server"]["api"]["listen"] == listen


def test_the_loopback_node_keeps_127_0_0_1_and_whitelists_only_loopback() -> None:
    """control: the control host's own telemt, API on 127.0.0.1, panel address 127.0.0.1."""
    text = NODE_C_TOML.replace(f'"{NODE_TUNNEL_IP}:9091"', '"127.0.0.1:9091"')
    api = ApiSettings(auth_header=API_AUTH, hub_awg_ip="127.0.0.1", port=9091)
    result = plan_layout(text, api=api)
    table = tomllib.loads(result.root_text)["server"]["api"]
    assert table["listen"] == "127.0.0.1:9091"
    assert table["whitelist"] == ["127.0.0.1/32"]
    assert result.api_host == "127.0.0.1"
    api_block = result.root_text.split("[server.api]", 1)[1].split("\n[", 1)[0]
    assert "0.0.0" + ".0" not in api_block


@pytest.mark.parametrize(
    "replacement",
    ['"10.99.3.1:9999"', '"10.99.3.1"', '"not-an-ip:9091"', '"[fd00::1]:9091"', "5"],
)
def test_the_default_refuses_a_listen_that_cannot_be_kept(replacement: str) -> None:
    from mtpanel.cutover.layout import LayoutError

    text = NODE_C_TOML.replace(f'"{NODE_TUNNEL_IP}:9091"', replacement)
    with pytest.raises(LayoutError):
        plan_layout(text, api=API)
    rebind = ApiSettings(
        auth_header=API_AUTH, hub_awg_ip=PANEL_TUNNEL_IP, port=9091, rebind_listen=True
    )
    assert 'listen = "0.0.0.0:9091"' in plan_layout(text, api=rebind).root_text  # the way out


def test_the_default_without_a_listen_key_refuses_and_names_the_flag() -> None:
    from mtpanel.cutover.layout import LayoutError

    text = NODE_C_TOML.replace(f'listen = "{NODE_TUNNEL_IP}:9091"\n', "")
    with pytest.raises(LayoutError, match="--rebind-api-listen"):
        plan_layout(text, api=API)


def test_a_different_node_key_is_replaced_with_a_warning_that_names_no_value() -> None:
    other = ApiSettings(auth_header="another-key-0123456789abcdef", hub_awg_ip=PANEL_TUNNEL_IP)
    result = plan_layout(NODE_C_TOML, api=other)
    assert any("auth_header of the node differs" in w for w in result.warnings)
    assert all(API_AUTH not in w and "another-key" not in w for w in result.warnings)


@pytest.mark.parametrize(
    ("listen", "rebind", "probe"),
    [
        (f"{NODE_TUNNEL_IP}:9091", False, NODE_TUNNEL_IP),  # the kept default on a tunnel address
        ("0.0.0.0:9091", False, "127.0.0.1"),
        ("127.0.0.1:9091", False, "127.0.0.1"),
        ("[::]:9091", False, "127.0.0.1"),
        (f"{NODE_TUNNEL_IP}:9091", True, "127.0.0.1"),  # --rebind-api-listen
        ("0.0.0.0:9091", True, "127.0.0.1"),
    ],
)
def test_the_cutover_health_check_always_comes_from_a_whitelisted_address(
    listen: str, rebind: bool, probe: str
) -> None:
    """The check connects to ``api_host`` from the node; telemt answers a client outside the
    whitelist with an empty reply, so that address must be in the generated whitelist by design."""
    text = NODE_C_TOML.replace(f'listen = "{NODE_TUNNEL_IP}:9091"', f'listen = "{listen}"')
    settings = ApiSettings(
        auth_header=API_AUTH, hub_awg_ip=PANEL_TUNNEL_IP, port=9091, rebind_listen=rebind
    )
    result = plan_layout(text, api=settings)
    assert result.api_host == probe
    whitelist = tomllib.loads(result.root_text)["server"]["api"]["whitelist"]
    assert f"{probe}/32" in whitelist
    assert f"{PANEL_TUNNEL_IP}/32" in whitelist
    assert set(whitelist) <= {f"{PANEL_TUNNEL_IP}/32", "127.0.0.1/32", f"{NODE_TUNNEL_IP}/32"}
