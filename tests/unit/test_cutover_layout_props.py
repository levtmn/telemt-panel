"""Round-trip properties of the layout split (design 12.3: merged == legacy except the API)."""

from __future__ import annotations

from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mtpanel.cutover.layout import ACCESS_TABLES, plan_layout
from tests.unit.test_cutover_support import API, API_AUTH, HUB, declared, load, merged

FIXTURE = Path(__file__).parent.parent / "fixtures" / "legacy" / "telemt.toml"

_names = st.from_regex(r"[a-z][a-z0-9_]{0,10}", fullmatch=True)
_hex = st.text(alphabet="0123456789abcdef", min_size=32, max_size=32)
_expiry = st.sampled_from(["2026-06-30T20:59:00Z", "2027-01-31T20:59:00Z", "2025-12-31T20:59:00Z"])
_comment = st.sampled_from(["", "  # c", "   # a comment"])
_PROFILE = settings(
    derandomize=True, max_examples=120, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)


@st.composite
def legacy_files(draw: st.DrawFn) -> str:
    users = draw(st.dictionaries(_names, _hex, max_size=8))
    parts: list[str] = [draw(st.sampled_from(["", "# top comment\n", "\n\n"]))]
    sections: list[str] = ["[general]\nuse_middle_proxy = true\n"]
    sections.append("[server]\nport = 443\n")
    if draw(st.booleans()):
        sections.append(
            '[server.api]\nenabled = true\nlisten = "127.0.0.1:9091"\n'
            'whitelist = ["127.0.0.1/32"]\n'
        )
    if draw(st.booleans()):
        sections.append("[access]\nuser_max_tcp_conns_global_each = 0\n")
    body = "".join(f'{n} = "{s}"{draw(_comment)}\n' for n, s in users.items())
    sections.append("[access.users]\n" + body)
    exp = {n: draw(_expiry) for n in users if draw(st.booleans())}
    if exp:
        sections.append(
            "[access.user_expirations]\n" + "".join(f'{n} = "{e}"\n' for n, e in exp.items())
        )
    disabled = [n for n in users if draw(st.booleans())]
    if disabled:
        sections.append("[access.user_enabled]\n" + "".join(f"{n} = false\n" for n in disabled))
    if users and draw(st.booleans()):
        sections.append("[access.user_data_quota]\n" + f"{next(iter(users))} = 1000\n")
    order = draw(st.permutations(sections))
    sep = draw(st.sampled_from(["\n", "\n\n", "# sep\n"]))
    return parts[0] + sep.join(order) + draw(st.sampled_from(["", "\n"]))


@_PROFILE
@given(text=legacy_files())
def test_merged_split_equals_legacy_without_api(text: str) -> None:
    result = plan_layout(text)
    assert merged(result.root_text, result.access_text) == declared(load(text))


@_PROFILE
@given(text=legacy_files())
def test_merged_split_equals_legacy_plus_exact_api_changes(text: str) -> None:
    result = plan_layout(text, api=API)
    m = merged(result.root_text, result.access_text)
    expected = declared(load(text))
    server = dict(expected["server"])
    server["api"] = {
        "enabled": True,
        "listen": "0.0.0.0:9091",
        "whitelist": [f"{HUB}/32", "127.0.0.1/32"],
        "auth_header": API_AUTH,
        "read_only": False,
    }
    expected["server"] = server
    assert m == expected
    assert result.root_text.startswith('include = "access/access.toml"\n')
    assert set(load(result.access_text)["access"]) == set(ACCESS_TABLES)


@_PROFILE
@given(text=legacy_files())
def test_split_is_deterministic(text: str) -> None:
    assert plan_layout(text, api=API) == plan_layout(text, api=API)


def test_the_importer_fixture_splits_and_merges_back() -> None:
    text = FIXTURE.read_text(encoding="utf-8")
    result = plan_layout(text, api=API)
    m = merged(result.root_text, result.access_text)
    assert m["access"]["users"] == load(text)["access"]["users"]
    assert m["access"]["user_source_deny"] == {"ghost": ["198.51.100.0/24"]}


def test_a_thousand_users_split_quickly_and_exactly() -> None:
    rows = "".join(f'user{i:04d} = "{i:032x}"\n' for i in range(1000))
    text = "[server]\nport = 443\n[access.users]\n" + rows
    result = plan_layout(text, api=API)
    assert result.users == 1000
    assert len(load(result.access_text)["access"]["users"]) == 1000
