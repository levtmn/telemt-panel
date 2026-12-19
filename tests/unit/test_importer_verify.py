"""verify_links: the legacy formula against mtpanel.links.build_links, byte for byte."""

from __future__ import annotations

import ast
import importlib.util
import inspect
import shutil
import sys
import textwrap
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from unittest.mock import MagicMock

import pytest

from mtpanel.importer import ImportPlan, parse_legacy_config, parse_telemt_toml, verify_links
from mtpanel.importer import verify as verify_mod
from mtpanel.importer.legacy import LegacyLink
from mtpanel.importer.plan import DbState, EntryPointItem
from mtpanel.importer.verify import LinkMismatch, legacy_link_url, legacy_links
from mtpanel.links import build_links
from tests.unit.test_importer_support import (
    FIXTURE_SECRETS,
    FIXTURES,
    SECRET_A,
    db_state,
    entry,
    generated_users,
    legacy_entries,
    load_clean,
    load_main,
    load_text,
    options,
    plan_of,
    settings,
    telemt_text,
)

ALL_SERVERS = ("203.0.113.10", "203.0.113.20", "198.51.100.10", "198.51.100.20")


def _link(
    server: str = "203.0.113.10", domain: str = "a.example.com", port: int = 443
) -> LegacyLink:
    return LegacyLink(0, "x", server, domain, port)


# --- the legacy formula ---------------------------------------------------------------------


def test_legacy_formula_literal() -> None:
    # hex("a.example.com") == 612e6578616d706c652e636f6d
    assert legacy_link_url(SECRET_A, _link()) == (
        "tg://proxy?server=203.0.113.10&port=443"
        "&secret=ee00112233445566778899aabbccddeeff612e6578616d706c652e636f6d"
    )


def test_legacy_formula_uses_the_port_and_keeps_the_secret_case() -> None:
    url = legacy_link_url("ABCDEF0123456789ABCDEF0123456789", _link(port=8443))
    assert url.startswith("tg://proxy?server=203.0.113.10&port=8443&secret=eeABCDEF0123456789")


def test_legacy_formula_encodes_a_non_ascii_domain_as_utf8() -> None:
    url = legacy_link_url(SECRET_A, _link(domain="é.example.com"))
    assert url.endswith("c3a92e6578616d706c652e636f6d")  # hex of the utf-8 bytes


@pytest.mark.parametrize("secret", ["", "short", SECRET_A[:-1], SECRET_A + "0", "g" * 32])
def test_legacy_formula_rejects_what_the_legacy_code_rejects(secret: str) -> None:
    assert legacy_links(secret, (_link(),)) == []


def test_legacy_formula_does_not_use_the_new_link_builder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("the legacy formula must not call mtpanel.links")

    monkeypatch.setattr(verify_mod, "build_links", boom)
    assert legacy_links(SECRET_A, (_link(), _link(port=1))) != []
    for function in (legacy_link_url, legacy_links):
        tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        used |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        assert "build_links" not in used
        assert "SECRET_RE" not in used  # the legacy pattern is a private copy
    assert verify_mod._LEGACY_SECRET_RE.pattern == "^[0-9a-fA-F]{32}$"  # copied, not imported


def test_the_two_implementations_agree_on_ordinary_inputs_and_differ_on_hostile_ones() -> None:
    """The reason the check exists: any input where they differ must be seen by verify_links."""
    secrets = [SECRET_A, "0" * 32, "F" * 32, "aB" * 16]
    same = ["203.0.113.10", "proxy.example.com", "[2001:db8::1]", "a_b-c.example.com"]
    differ = ["a b", "x&server=y", "\u00e9.example.com", "a/b"]
    for secret in secrets:
        for port in (1, 443, 8443, 65535):
            for server in same:
                new = build_links(secret, [_Entry(server, port)])
                assert new[0].url == legacy_link_url(secret, _link(server=server, port=port))
            for server in differ:
                new = build_links(secret, [_Entry(server, port)])
                assert new[0].url != legacy_link_url(secret, _link(server=server, port=port))


class _Entry:
    label = "x"
    tls_domain = "a.example.com"

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port


# --- identical ------------------------------------------------------------------------------


def test_all_links_registered_gives_n_of_n_identical() -> None:
    legacy = load_main()
    plan = plan_of(legacy, db_state(entry_points=legacy_entries(legacy)))
    result = verify_links(plan, legacy.config)
    assert result.status == "identical"
    assert result.ok
    assert result.summary == "9 of 9 identical"  # the skipped users do not count
    assert result.users_checked == 9
    assert result.mismatches == ()
    assert result.unregistered == ()
    assert result.legacy_link_count == 4
    assert result.order_ok
    assert result.notes == ()


def test_links_created_by_the_node_options_are_identical_too() -> None:
    legacy = load_clean()
    plan = plan_of(legacy, node_name="primary", node_ips=ALL_SERVERS, node_awg_ip="10.66.0.10")
    assert [e.action for e in plan.entry_points] == ["create"] * 4
    result = verify_links(plan, legacy.config)
    assert result.status == "identical"
    assert result.summary == "6 of 6 identical"


def test_uppercase_and_mixed_case_secrets_are_covered() -> None:
    legacy = load_main()
    plan = plan_of(legacy, db_state(entry_points=legacy_entries(legacy)))
    result = verify_links(plan, legacy.config)
    kept = {i.username for i in plan.users if i.target is not None}
    assert {"judy", "olivia"} <= kept
    assert result.ok


# --- pending ----------------------------------------------------------------------------------


def test_nothing_registered_is_pending_not_a_mismatch() -> None:
    legacy = load_main()
    result = verify_links(plan_of(legacy), legacy.config)
    assert result.status == "pending"
    assert not result.ok
    assert result.summary == "0 of 9 identical"
    assert result.unregistered == (0, 1, 2, 3)
    assert result.mismatches == ()
    assert "4 of 4 legacy link(s) have no entry point yet" in result.notes[0]


def test_partly_registered_lists_the_missing_indexes() -> None:
    legacy = load_clean()
    plan = plan_of(legacy, db_state(entry_points=legacy_entries(legacy)[:2]))
    result = verify_links(plan, legacy.config)
    assert result.status == "pending"
    assert result.unregistered == (2, 3)
    assert result.users_identical == 0


# --- mismatch ---------------------------------------------------------------------------------


def test_a_corrupted_entry_point_domain_is_reported() -> None:
    legacy = load_clean()
    entries = legacy_entries(legacy)
    entries[2] = replace(entries[2], tls_domain="evil.example.com")
    result = verify_links(plan_of(legacy, db_state(entry_points=entries)), legacy.config)
    assert result.status == "mismatch"
    assert not result.ok
    assert result.users_identical == 0
    # an entry point is identified by (host, port, tls_domain): with another domain it is no longer
    # the entry point of legacy link 2 but an extra one, and link 2 has none
    assert result.unregistered == (2,)
    assert result.extra_entry_points == (entries[2].label,)
    assert result.mismatches == ()
    assert "not in the legacy [[links]]" in " ".join(result.notes)


def test_a_corrupted_planned_entry_point_is_reported_too() -> None:
    legacy = load_clean()
    plan = plan_of(legacy, node_name="primary", node_ips=ALL_SERVERS, node_awg_ip="10.66.0.10")
    corrupted = tuple(
        replace(e, tls_domain="evil.example.com") if e.index == 1 else e for e in plan.entry_points
    )
    result = verify_links(replace(plan, entry_points=corrupted), legacy.config)
    assert result.status == "mismatch"
    assert {m.link_index for m in result.mismatches} == {1}


def test_a_different_port_is_not_the_same_entry_point() -> None:
    legacy = load_clean()
    entries = legacy_entries(legacy)
    entries[3] = replace(entries[3], port=9443)  # the legacy link 4 is on 8443
    result = verify_links(plan_of(legacy, db_state(entry_points=entries)), legacy.config)
    assert result.status == "mismatch"  # link 4 is unregistered and the 9443 one is an extra
    assert result.unregistered == (3,)
    assert result.extra_entry_points == ("entry 4",)


def test_a_host_written_in_another_case_gives_other_bytes(tmp_path: Path) -> None:
    config = '[[links]]\nlabel = "m"\nserver = "Proxy.Example.com"\ndomain = "d.example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    # the domain layer stores hosts lowercased, so the new link differs from the legacy one
    plan = plan_of(
        legacy, node_name="edge", node_ips=("proxy.example.com",), node_awg_ip="10.66.0.10"
    )
    assert plan.entry_points[0].action == "create"
    assert plan.entry_points[0].host == "proxy.example.com"
    result = verify_links(plan, legacy.config)
    assert result.status == "mismatch"
    assert result.mismatches == (LinkMismatch("alice", 0),)


def test_a_domain_in_upper_case_gives_other_bytes(tmp_path: Path) -> None:
    config = '[[links]]\nlabel = "m"\nserver = "8.8.8.8"\ndomain = "WWW.Example.com"\n'
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, config)
    plan = plan_of(legacy, node_name="edge", node_ips=("8.8.8.8",), node_awg_ip="10.66.0.10")
    assert plan.entry_points[0].tls_domain == "www.example.com"  # normalised by the domain layer
    assert verify_links(plan, legacy.config).status == "mismatch"


def test_an_extra_visible_entry_point_is_a_mismatch_but_a_hidden_one_is_not() -> None:
    legacy = load_clean()
    entries = [*legacy_entries(legacy), entry(9, "9.9.9.9", sort_order=99)]
    visible = verify_links(plan_of(legacy, db_state(entry_points=entries)), legacy.config)
    assert visible.status == "mismatch"
    assert visible.extra_entry_points == ("entry 9",)
    assert visible.users_identical == 0
    assert "not in the legacy [[links]]" in visible.notes[0]
    hidden = [*legacy_entries(legacy), entry(9, "9.9.9.9", sort_order=99, in_links=False)]
    assert verify_links(plan_of(legacy, db_state(entry_points=hidden)), legacy.config).ok


def test_a_different_order_is_a_mismatch() -> None:
    legacy = load_clean()
    entries = legacy_entries(legacy)
    entries[0] = replace(entries[0], sort_order=500)
    result = verify_links(plan_of(legacy, db_state(entry_points=entries)), legacy.config)
    assert result.status == "mismatch"
    assert not result.order_ok
    assert result.mismatches == ()  # every URL is right; the order is what differs
    assert "order" in " ".join(result.notes)


def test_a_mismatch_plan_overrides_nothing_in_the_plan() -> None:
    legacy = load_clean()
    plan = plan_of(legacy, db_state(entry_points=legacy_entries(legacy)))
    verify_links(plan, legacy.config)
    assert plan.counts()["create"] == 6  # verification is a pure read


# --- scope and edge cases -----------------------------------------------------------------------


def test_without_a_config_nothing_is_checked() -> None:
    legacy = load_main()
    result = verify_links(plan_of(legacy), None)
    assert result.status == "not_checked"
    assert result.users_checked == 0
    assert not result.ok
    assert "no config.toml given" in result.notes[0]


def test_zero_links_is_vacuously_identical(tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}), None, "[telemt]\nx = 1\n")
    result = verify_links(plan_of(legacy), legacy.config)
    assert result.status == "identical"
    assert result.summary == "1 of 1 identical"
    assert result.legacy_link_count == 0


def test_skipped_users_are_not_checked() -> None:
    legacy = load_main()
    plan = plan_of(legacy, db_state(entry_points=legacy_entries(legacy)))
    assert plan.counts()["skip"] == 8
    assert verify_links(plan, legacy.config).users_checked == 9


def test_the_result_never_contains_a_secret() -> None:
    legacy = load_clean()
    entries = legacy_entries(legacy)
    entries[0] = replace(entries[0], tls_domain="evil.example.com")
    result = verify_links(plan_of(legacy, db_state(entry_points=entries)), legacy.config)
    text = repr(result) + str(result.summary) + " ".join(result.notes)
    for secret in FIXTURE_SECRETS:
        assert secret.lower() not in text.lower()
    assert "tg://" not in text
    assert LinkMismatch.__slots__ == ("username", "link_index")  # only a name and an index


def test_an_invalid_entry_point_row_is_a_mismatch_not_a_crash() -> None:
    legacy = load_clean()
    entries = legacy_entries(legacy)
    entries[1] = replace(entries[1], tls_domain="")  # a hand-edited row: build_links raises
    result = verify_links(plan_of(legacy, db_state(entry_points=entries)), legacy.config)
    assert result.status == "mismatch"
    assert result.unregistered == (1,)
    assert result.extra_entry_points == (entries[1].label,)


def test_planned_items_without_a_complete_address_are_ignored() -> None:
    legacy = load_clean()
    plan = plan_of(legacy)
    broken = replace(
        plan,
        entry_points=(EntryPointItem(0, "x", "create", host=None, port=None, tls_domain=None),),
    )
    assert broken.effective_entry_points() == []
    assert verify_links(broken, legacy.config).status == "pending"


def test_a_thousand_users_are_verified_quickly(tmp_path: Path) -> None:
    telemt, meta = generated_users(1000)
    config = tmp_path / "c.toml"
    config.write_text(
        "".join(
            f'[[links]]\nlabel = "l{n}"\nserver = "203.0.113.{n + 10}"\n'
            f'domain = "a{n}.example.com"\n'
            for n in range(4)
        ),
        encoding="utf-8",
    )
    legacy = load_text(tmp_path, telemt, meta, config.read_text(encoding="utf-8"))
    plan = plan_of(legacy, db_state(entry_points=legacy_entries(legacy)))
    # CPU time of this process, not wall time: a busy machine must not fail the test
    started = time.process_time()
    result = verify_links(plan, legacy.config)
    assert time.process_time() - started < 2.0
    assert result.summary == "1000 of 1000 identical"


def test_verify_accepts_a_plan_built_by_the_public_api() -> None:
    from mtpanel.importer import plan_import

    legacy = load_clean()
    plan: ImportPlan = plan_import(legacy, DbState(), settings(), options())
    assert verify_links(plan, legacy.config).users_checked == 6


# --- review round: the independent copy of the formula against the REAL legacy code ---------


LEGACY_APP = Path(__file__).resolve().parents[2] / "legacy" / "app.py"


@pytest.fixture(scope="module")
def legacy_app(tmp_path_factory: pytest.TempPathFactory) -> Iterator[ModuleType]:
    """The real ``v1-panel/app.py`` running on a copy of the fixture ``config.toml``.

    Flask and bcrypt are not dependencies of v2, so they are replaced by mocks while the module
    executes (its top level only builds a Flask app object); ``build_links`` and the regexes are
    plain Python and run unchanged. ``PROXY_LINKS`` is read from the fixture's ``[[links]]`` by
    the legacy code itself, so the result does not depend on how the importer parses the file.
    """
    if not LEGACY_APP.is_file():
        pytest.skip("the v1 panel (reference implementation) is not part of this repository")
    config = tmp_path_factory.mktemp("legacy-app") / "config.toml"
    shutil.copy(FIXTURES / "config.fixture.toml", config)
    original = config.read_text(encoding="utf-8")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("TELEMT_PANEL_CONFIG", str(config))
        patch.setattr(sys, "dont_write_bytecode", True)
        for name in ("flask", "bcrypt"):
            patch.setitem(sys.modules, name, MagicMock())
        spec = importlib.util.spec_from_file_location("legacy_app_for_verify", LEGACY_APP)
        assert spec is not None
        assert spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        yield module
    assert config.read_text(encoding="utf-8") == original  # the legacy bootstrap changed nothing


def test_the_fixture_runs_the_real_legacy_code_on_the_fixture_links(legacy_app: ModuleType) -> None:
    assert [link["label"] for link in legacy_app.PROXY_LINKS] == [
        "primary - direct",
        "primary - via front",
        "reserve - direct",
        "reserve - via front",
    ]
    assert legacy_app.SECRET_RE.pattern == verify_mod._LEGACY_SECRET_RE.pattern


def test_the_verifier_formula_equals_the_real_legacy_build_links_for_every_fixture_user(
    legacy_app: ModuleType,
) -> None:
    config = parse_legacy_config(FIXTURES / "config.fixture.toml")
    users, _ = parse_telemt_toml(FIXTURES / "telemt.toml")
    raw_secrets = [
        "00112233445566778899aabbccddeeff",
        "ABCDEF0123456789ABCDEF0123456789",
        "ABCDEF0123456789abcdef0123456789",
        "zzzz-this-is-not-a-secret",  # the legacy code returns no links for these
        "0123456789abcdef0123456789abcde",
        "",
        "0" * 32,
        "f" * 32,
    ]
    secrets = [u.secret for u in users if u.secret] + raw_secrets
    assert len(secrets) >= 10
    for secret in secrets:
        real = [item["url"] for item in legacy_app.build_links(secret)]
        assert legacy_links(secret, config.links) == real
        assert len(real) in (0, 4)
    # and the labels/order of the links the importer parsed are the legacy ones
    assert [link.label for link in config.links] == [
        item["label"] for item in legacy_app.build_links(SECRET_A)
    ]


def test_the_new_builder_with_the_registered_links_equals_the_real_legacy_output(
    legacy_app: ModuleType,
) -> None:
    """The end-to-end claim of the check, against the real code instead of the copy."""
    legacy = load_main()
    plan = plan_of(legacy, db_state(entry_points=legacy_entries(legacy)))
    result = verify_links(plan, legacy.config)
    assert result.status == "identical"
    for item in plan.users:
        if item.target is None:
            continue
        real = [link["url"] for link in legacy_app.build_links(item.target.secret)]
        built = [
            link.url for link in build_links(item.target.secret, plan.effective_entry_points())
        ]
        assert built == real, item.username
