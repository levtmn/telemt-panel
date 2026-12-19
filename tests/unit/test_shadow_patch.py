"""``patch_telemt_toml``: every row of design 12.2 step 3, refusals, layouts, idempotency."""

# ruff: noqa: S104

from __future__ import annotations

import hashlib
import re
from typing import Any

import pytest

from mtpanel.shadow import patch as patch_mod
from mtpanel.shadow.patch import ShadowPatchError
from tests.unit.test_shadow_support import (
    HUB,
    LEGACY,
    LEGACY_PATCHED,
    MIRROR,
    SECRET,
    SECRET_2,
    load,
    patch,
)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def api_of(text: str) -> dict[str, Any]:
    server: dict[str, Any] = load(text)["server"]
    api: dict[str, Any] = server.get("api") or server["admin_api"]
    return api


# ---------------------------------------------------------------------------
# The standard legacy file
# ---------------------------------------------------------------------------


def test_legacy_file_without_mirrors_is_patched_exactly() -> None:
    r = patch(LEGACY)
    assert r.new_text == LEGACY_PATCHED
    assert r.changes == [
        'server.api.listen: "127.0.0.1:9091" -> "0.0.0.0:9091"',
        'server.api.whitelist: added "10.66.0.1/32"',
        "server.api.auth_header: added (empty)",
        'general.links.show: "*" -> []',
    ]
    assert r.old_sha256 == sha(LEGACY)
    assert r.new_sha256 == sha(LEGACY_PATCHED)
    assert not r.is_noop


def test_values_after_the_patch() -> None:
    data = load(patch(LEGACY).new_text)
    assert data["server"]["api"] == {
        "enabled": True,
        "listen": "0.0.0.0:9091",
        "whitelist": ["127.0.0.1/32", "10.66.0.1/32"],
        "auth_header": "",
    }
    assert data["general"]["links"]["show"] == []
    assert data["general"]["use_middle_proxy"] is True
    assert data["access"]["users"] == {"alice": SECRET, "bob": SECRET_2}


def test_no_mirrors_means_no_listener_and_a_warning() -> None:
    r = patch(LEGACY)
    assert "listeners" not in load(r.new_text)["server"]
    assert "proxy_protocol_trusted_cidrs" not in load(r.new_text)["server"]
    assert any("no mirror" in w for w in r.warnings)


def test_every_unrelated_line_survives_in_order() -> None:
    old, new = LEGACY.splitlines(), patch(LEGACY).new_text.splitlines()
    pos = 0
    for line in old:
        if line.startswith(("show", "listen", "whitelist")):
            continue
        pos = new.index(line, pos) + 1


@pytest.mark.parametrize("text", [LEGACY, LEGACY_PATCHED])
def test_patching_twice_is_a_noop(text: str) -> None:
    once = patch(text, (MIRROR,))
    twice = patch(once.new_text, (MIRROR,))
    assert twice.new_text == once.new_text
    assert twice.changes == []
    assert twice.is_noop
    assert twice.old_sha256 == twice.new_sha256 == once.new_sha256


def test_already_patched_file_has_no_changes_and_identical_text() -> None:
    r = patch(LEGACY_PATCHED)
    assert r.changes == []
    assert r.new_text == LEGACY_PATCHED
    assert r.old_sha256 == r.new_sha256 == sha(LEGACY_PATCHED)


# ---------------------------------------------------------------------------
# [server.api]
# ---------------------------------------------------------------------------

BASE = '[general]\nuse_middle_proxy = true\n\n[access.users]\nalice = "' + SECRET + '"\n'


def with_api(body: str) -> str:
    return BASE + "\n[server.api]\n" + body


def test_missing_api_table_is_appended_with_all_keys() -> None:
    r = patch(BASE)
    assert r.new_text.startswith(BASE)
    tail = r.new_text[len(BASE) :]
    assert tail == (
        "\n# mtpanel shadow mode: added by `mtpanel shadow script`\n"
        "[server.api]\n"
        "enabled = true\n"
        'listen = "0.0.0.0:9091"\n'
        'whitelist = ["127.0.0.1/32", "10.66.0.1/32"]\n'
        'auth_header = ""\n'
        "\n[general.links]\n"
        "show = []\n"
    )
    assert api_of(r.new_text)["whitelist"] == ["127.0.0.1/32", "10.66.0.1/32"]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ('enabled = false\nlisten = "0.0.0.0:9091"\n', True),
        ("enabled = true\n", True),
        ("enabled=false # off\n", True),
    ],
)
def test_enabled_is_turned_on(body: str, expected: bool) -> None:
    r = patch(with_api(body))
    assert api_of(r.new_text)["enabled"] is expected
    if "false" in body:
        assert any("API is turned on" in w for w in r.warnings)
        assert "server.api.enabled: false -> true" in r.changes


def test_comment_after_a_replaced_value_stays() -> None:
    r = patch(with_api("enabled = false # off\nlisten = '127.0.0.1:9091' # local\n"))
    assert "enabled = true # off\n" in r.new_text
    assert 'listen = "0.0.0.0:9091" # local\n' in r.new_text


def test_enabled_missing_is_added_explicitly() -> None:
    r = patch(with_api('listen = "0.0.0.0:9091"\n'))
    assert "server.api.enabled: added (true)" in r.changes
    assert api_of(r.new_text)["enabled"] is True


@pytest.mark.parametrize("read_only", ["true", "false"])
def test_read_only_is_never_changed(read_only: str) -> None:
    r = patch(with_api(f"read_only = {read_only}\n"))
    assert api_of(r.new_text)["read_only"] is (read_only == "true")
    assert f"read_only = {read_only}\n" in r.new_text
    assert any("read_only is true" in w for w in r.warnings) is (read_only == "true")


def test_read_only_absent_stays_absent() -> None:
    assert "read_only" not in api_of(patch(with_api("enabled = true\n")).new_text)


@pytest.mark.parametrize(
    ("existing", "added"),
    [
        ('["127.0.0.1/32"]', ["10.66.0.1/32"]),
        ('["10.66.0.1/32"]', ["127.0.0.1/32"]),
        ('["127.0.0.1/32", "10.66.0.1/32"]', []),
        ('["10.66.0.1/32", "127.0.0.1/32"]', []),
        ('["127.0.0.0/8"]', ["10.66.0.1/32"]),  # 127.0.0.1 is covered by the /8
        ('["10.66.0.0/24", "127.0.0.1"]', []),  # the /24 covers the hub; a bare IP is a /32
        ('["192.0.2.0/24"]', ["127.0.0.1/32", "10.66.0.1/32"]),
        ("[]", ["127.0.0.1/32", "10.66.0.1/32"]),
        ('["0.0.0.0/0"]', []),
        ('["::/0"]', ["127.0.0.1/32", "10.66.0.1/32"]),  # IPv6 never covers IPv4
    ],
)
def test_whitelist_is_the_union_and_never_loses_an_entry(existing: str, added: list[str]) -> None:
    r = patch(with_api(f"whitelist = {existing}\n"))
    before = re.findall(r'"([^"]+)"', existing)
    after = api_of(r.new_text)["whitelist"]
    assert after[: len(before)] == before
    assert after[len(before) :] == added
    assert ("server.api.whitelist: added " in " ".join(r.changes)) is bool(added)


def test_empty_whitelist_warns_that_it_allowed_everybody() -> None:
    r = patch(with_api("whitelist = []\n"))
    assert any("allows every source" in w for w in r.warnings)


def test_catch_all_and_extra_entries_are_reported_not_removed() -> None:
    r = patch(with_api('whitelist = ["0.0.0.0/0", "192.0.2.0/24"]\n'))
    assert any("catch-all" in w for w in r.warnings)
    assert any("keeps 2 existing entries" in w for w in r.warnings)
    assert api_of(r.new_text)["whitelist"][:2] == ["0.0.0.0/0", "192.0.2.0/24"]


def test_multiline_whitelist_with_comments_gets_entries_inserted_in_place() -> None:
    body = 'whitelist = [\n  "192.0.2.0/24",  # office\n  # the old panel\n  "127.0.0.1/32"\n]\n'
    r = patch(with_api(body))
    assert '"192.0.2.0/24",  # office' in r.new_text
    assert "  # the old panel\n" in r.new_text
    assert api_of(r.new_text)["whitelist"] == ["192.0.2.0/24", "127.0.0.1/32", "10.66.0.1/32"]


def test_whitelist_with_trailing_comma_and_comment_after_the_last_entry() -> None:
    r = patch(with_api('whitelist = [\n  "192.0.2.0/24", # office\n]\n'))
    assert api_of(r.new_text)["whitelist"] == ["192.0.2.0/24", "127.0.0.1/32", "10.66.0.1/32"]
    assert "# office" in r.new_text


def test_empty_multiline_whitelist_with_a_comment() -> None:
    r = patch(with_api("whitelist = [\n  # nobody yet\n]\n"))
    assert api_of(r.new_text)["whitelist"] == ["127.0.0.1/32", "10.66.0.1/32"]
    assert "# nobody yet" in r.new_text


@pytest.mark.parametrize(
    ("listen", "changed"),
    [
        ('"127.0.0.1:9091"', True),
        ('"0.0.0.0:9091"', False),
        ('"[::]:9091"', True),
        ('"10.66.0.5:9091"', True),
        ("'127.0.0.1:9091'", True),  # literal string
    ],
)
def test_listen_becomes_all_interfaces_on_the_same_port(listen: str, changed: bool) -> None:
    r = patch(with_api(f"listen = {listen}\n"))
    assert api_of(r.new_text)["listen"] == "0.0.0.0:9091"
    assert any(c.startswith("server.api.listen") for c in r.changes) is changed


def test_listen_missing_is_added() -> None:
    r = patch(with_api("enabled = true\n"))
    assert api_of(r.new_text)["listen"] == "0.0.0.0:9091"
    assert 'server.api.listen: added ("0.0.0.0:9091")' in r.changes


def test_custom_api_port() -> None:
    r = patch(with_api('listen = "127.0.0.1:19091"\n'), api_port=19091)
    assert api_of(r.new_text)["listen"] == "0.0.0.0:19091"


def test_listen_on_another_port_is_refused() -> None:
    with pytest.raises(ShadowPatchError, match="another port than the node's API port 9091"):
        patch(with_api('listen = "127.0.0.1:19091"\n'))


@pytest.mark.parametrize(
    "listen", ['"nonsense"', '"host:"', '"host:0"', '"host:70000"', '"host:65536"', '":9091"', "5"]
)
def test_unparsable_listen_is_refused(listen: str) -> None:
    with pytest.raises(ShadowPatchError, match=r"server\.api\.listen"):
        patch(with_api(f"listen = {listen}\n"))


def test_non_empty_auth_header_is_refused_and_not_echoed() -> None:
    token = "Bearer-Super-Secret-Value-123"
    with pytest.raises(ShadowPatchError, match="auth_header is already set") as exc:
        patch(with_api(f'auth_header = "{token}"\n'))
    assert token not in str(exc.value)
    assert "not shown" in str(exc.value)


def test_empty_auth_header_is_kept_and_missing_is_added() -> None:
    kept = patch(with_api('auth_header = ""\n'))
    assert kept.new_text.count("auth_header") == 1
    added = patch(with_api("enabled = true\n"))
    assert 'auth_header = ""' in added.new_text


@pytest.mark.parametrize(
    "body",
    ['enabled = "yes"\n', "auth_header = 5\n", "read_only = 1\n", 'whitelist = "127.0.0.1/32"\n'],
)
def test_wrongly_typed_api_keys_are_refused(body: str) -> None:
    with pytest.raises(ShadowPatchError, match=r"server\.api"):
        patch(with_api(body))


def test_whitelist_entry_that_is_not_a_network_is_refused() -> None:
    with pytest.raises(ShadowPatchError, match="not an IP network"):
        patch(with_api('whitelist = ["not-an-ip"]\n'))


def test_legacy_alias_admin_api_is_patched_in_place() -> None:
    text = BASE + '\n[server.admin_api]\nenabled = true\nlisten = "127.0.0.1:9091"\n'
    r = patch(text)
    server = load(r.new_text)["server"]
    assert "api" not in server
    assert server["admin_api"]["listen"] == "0.0.0.0:9091"
    assert "[server.api]" not in r.new_text


def test_both_api_and_alias_are_refused() -> None:
    text = BASE + "\n[server.api]\nenabled = true\n\n[server.admin_api]\nenabled = true\n"
    with pytest.raises(ShadowPatchError, match="legacy alias"):
        patch(text)


# ---------------------------------------------------------------------------
# [general.links]
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("links", "change"),
    [
        ('show = "*"', 'general.links.show: "*" -> []'),
        ('show = ["alice", "bob"]', "general.links.show: a list of 2 -> []"),
        ('show = "alice"', "general.links.show: str -> []"),
        ("show = [\n  # none\n]", None),
        ("show = []", None),
        ('public_host = "h"', "general.links.show: added ([])"),
    ],
)
def test_links_show_becomes_empty(links: str, change: str | None) -> None:
    text = f"[general]\nx = 1\n\n[general.links]\n{links}\n\n[server.api]\nenabled = true\n"
    r = patch(text)
    assert load(r.new_text)["general"]["links"]["show"] == []
    mine = [c for c in r.changes if c.startswith("general.links")]
    assert mine == ([] if change is None else [change])
    if "public_host" in links:
        assert load(r.new_text)["general"]["links"]["public_host"] == "h"


def test_links_table_is_created_when_the_file_has_none() -> None:
    r = patch("[general]\nx = 1\n[server.api]\nenabled = true\n")
    assert load(r.new_text)["general"] == {"x": 1, "links": {"show": []}}
    assert "general.links.show: added ([])" in r.changes


def test_links_show_secrets_are_not_leaked_into_changes() -> None:
    r = patch(f'[general.links]\nshow = ["{SECRET}"]\n[server.api]\nenabled = true\n')
    assert SECRET not in " ".join(r.changes + r.warnings)


# ---------------------------------------------------------------------------
# Refusals about the file as a whole
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("this is = not [valid", "not valid TOML"),
        ("", "does not look like a telemt config"),
        ("[tool.black]\nline-length = 100\n", "does not look like a telemt config"),
        ('include = "access/access.toml"\n[server]\nport = 1\n', "`include` line"),
        ("server = 5\n", r"\[server\] must be a table"),
        ("[server]\napi = 5\n", r"\[server.api\] must be a table"),
        ("[access]\nusers = 1\n[general]\nlinks = 3\n", r"\[general.links\] must be a table"),
        ("access = 5\n[server]\nport = 1\n", r"\[access\] must be a table"),
    ],
)
def test_not_a_patchable_telemt_file_is_refused(text: str, message: str) -> None:
    with pytest.raises(ShadowPatchError, match=message):
        patch(text)


def test_invalid_toml_error_does_not_echo_the_secret() -> None:
    with pytest.raises(ShadowPatchError) as exc:
        patch(f'[access.users]\nalice = "{SECRET}\n')
    assert SECRET not in str(exc.value)


def test_refusal_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="TOML"):
        patch("x = [")


def test_size_limit_is_exactly_8_mib(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(patch_mod, "MAX_CONFIG_BYTES", len(LEGACY.encode()))
    patch(LEGACY)  # exactly at the limit: fine
    with pytest.raises(ShadowPatchError, match="larger than 8 MiB"):
        patch(LEGACY + "#")
    assert len(LEGACY.encode()) == patch_mod.MAX_CONFIG_BYTES


def test_default_size_limit_is_8_mib() -> None:
    monkeypatch_value = patch_mod.MAX_CONFIG_BYTES
    assert monkeypatch_value == 8 * 1024 * 1024


# ---------------------------------------------------------------------------
# Argument validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hub", ["", "nonsense", "10.66.0.256", "0.0.0.0", "127.0.0.2", "224.0.0.1", "::1"]
)
def test_bad_hub_ip_is_refused(hub: str) -> None:
    with pytest.raises(ShadowPatchError, match="hub_awg_ip"):
        patch(LEGACY, hub=hub)


@pytest.mark.parametrize("ip", ["", "nonsense", "0.0.0.0", "127.0.0.1", "::1", "224.0.0.1"])
def test_bad_mirror_ip_is_refused(ip: str) -> None:
    with pytest.raises(ShadowPatchError, match="mirror source IP"):
        patch(LEGACY, (ip,))


@pytest.mark.parametrize("port", [0, -1, 65536, True, "8443"])
def test_bad_mirror_port_is_refused(port: Any) -> None:
    with pytest.raises(ShadowPatchError, match="mirror_listen_port"):
        patch(LEGACY, port=port)


@pytest.mark.parametrize("port", [0, 65536, False])
def test_bad_api_port_is_refused(port: Any) -> None:
    with pytest.raises(ShadowPatchError, match="api_port"):
        patch(LEGACY, api_port=port)


@pytest.mark.parametrize("port", [1, 65535])
def test_port_boundaries_are_accepted(port: int) -> None:
    patch(LEGACY, (MIRROR,), port=port)


def test_mirror_port_equal_to_the_api_port_is_refused() -> None:
    with pytest.raises(ShadowPatchError, match="differ from the API port"):
        patch(LEGACY, (MIRROR,), port=9091)


def test_mirror_port_equal_to_the_api_port_is_fine_without_mirrors() -> None:
    patch(LEGACY, (), port=9091)


def test_text_must_be_a_str() -> None:
    with pytest.raises(TypeError):
        patch_mod.patch_telemt_toml(  # type: ignore[arg-type]
            b"x", hub_awg_ip=HUB, mirror_source_ips=(), mirror_listen_port=1
        )


def test_listen_port_boundary_and_host_bits_in_the_whitelist() -> None:
    r = patch(with_api('listen = "127.0.0.1:65535"\nwhitelist = ["10.0.0.5/24"]\n'), api_port=65535)
    assert api_of(r.new_text)["listen"] == "0.0.0.0:65535"
    assert api_of(r.new_text)["whitelist"][0] == "10.0.0.5/24"  # kept as written


def test_multiline_whitelist_with_a_trailing_comma_keeps_its_style() -> None:
    r = patch(with_api('whitelist = [\n  "192.0.2.0/24", # office\n]\n'))
    assert '  "192.0.2.0/24", "127.0.0.1/32", "10.66.0.1/32", # office\n]\n' in r.new_text
    r = patch(with_api('whitelist = [\n  "192.0.2.0/24" # office\n]\n'))
    assert '  "192.0.2.0/24", "127.0.0.1/32", "10.66.0.1/32" # office\n]\n' in r.new_text
