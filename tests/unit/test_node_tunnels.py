# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""Per-node tunnel addresses (``nodes.panel_ip``, ``[net] awg_subnets``) and the loopback node."""

from __future__ import annotations

import ipaddress
import sqlite3
import tomllib
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy.ext.asyncio import AsyncSession
from typer.testing import CliRunner

from mtpanel.cli_cmds import node as node_cmd
from mtpanel.config import Net, Settings
from mtpanel.cutover.layout import ApiSettings, LayoutError, plan_layout
from mtpanel.db import migrate
from mtpanel.db.engine import create_empty_database
from mtpanel.domain import nodes
from mtpanel.domain.errors import Conflict, ValidationError
from mtpanel.shadow.patch import ShadowPatchError, patch_telemt_toml
from mtpanel.ssh import args as ssh_args
from mtpanel.ssh.errors import InvalidArgument
from mtpanel.timeutil import FakeClock
from tests.unit.test_cutover_support import LEGACY as CUTOVER_LEGACY
from tests.unit.test_domain_support import ACTOR, make_clock, make_settings
from tests.unit.test_shadow_support import LEGACY as SHADOW_LEGACY
from tests.unit.test_shadow_support import MIRROR

runner = CliRunner()


def tunnels(*extra: str, **net: Any) -> Settings:
    return Settings(env="dev", net=Net(awg_subnets=list(extra), **net))


MULTI = tunnels("10.99.3.0/24", "10.99.5.0/24")


async def add_node(session: AsyncSession, **overrides: Any) -> nodes.NodeRow:
    params: dict[str, Any] = {
        "name": "node-a",
        "public_ipv4": "8.8.8.8",
        "awg_ip": "10.99.3.1",
        "tls_domain": "www.example.com",
    }
    params.update(overrides)
    return await nodes.create_node(
        session,
        actor=ACTOR,
        settings=params.pop("settings", MULTI),
        clock=make_clock(),
        **params,
    )


# --- config -------------------------------------------------------------------------------------


def test_allowed_subnets_is_the_default_subnet_plus_the_list_without_duplicates() -> None:
    assert [str(n) for n in Net().allowed_subnets] == ["10.66.0.0/24"]
    net = Net(awg_subnets=["10.99.3.0/24", "10.66.0.0/24", "10.99.3.0/24", "10.99.5.0/24"])
    assert [str(n) for n in net.allowed_subnets] == ["10.66.0.0/24", "10.99.3.0/24", "10.99.5.0/24"]


@pytest.mark.parametrize(
    "entry",
    [
        "10.0.0.0/8",
        "10.99.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "192.168.1.5/32",
        "10.99.3.0/24",
    ],
)
def test_private_subnets_are_accepted(entry: str) -> None:
    assert ipaddress.IPv4Network(entry) in Net(awg_subnets=[entry]).awg_subnets


@pytest.mark.parametrize(
    "entry",
    [
        "8.8.8.0/24",  # public
        "100.64.0.0/10",  # CGNAT
        "127.0.0.0/8",  # loopback
        "172.32.0.0/16",  # just outside 172.16/12
        "192.169.0.0/16",
        "11.0.0.0/8",
        "0.0.0.0/0",
        "10.0.0.0/7",  # prefix shorter than /8 (and not private)
        "192.0.0.0/4",
    ],
)
def test_public_or_too_wide_subnets_are_refused(entry: str) -> None:
    with pytest.raises(PydanticValidationError):
        Net(awg_subnets=[entry])


def test_subnet_list_has_at_most_sixteen_entries() -> None:
    sixteen = [f"10.8.{i}.0/24" for i in range(16)]
    assert len(Net(awg_subnets=sixteen).awg_subnets) == 16
    with pytest.raises(PydanticValidationError, match="at most 16"):
        Net(awg_subnets=[*sixteen, "10.99.99.0/24"])


def test_hub_and_probe_must_stay_inside_awg_subnet_not_the_list() -> None:
    with pytest.raises(PydanticValidationError):
        Net(awg_subnets=["10.99.3.0/24"], hub_awg_ip="10.99.3.1")


def test_awg_subnets_come_from_toml(tmp_path: Path) -> None:
    data = tomllib.loads('env = "dev"\n[net]\nawg_subnets = ["10.99.3.0/24"]\n')
    assert Settings.model_validate(data).net.allowed_subnets[-1] == ipaddress.IPv4Network(
        "10.99.3.0/24"
    )


# --- panel_ip_for -------------------------------------------------------------------------------


class _N:
    def __init__(self, awg_ip: str, panel_ip: str | None) -> None:
        self.awg_ip = awg_ip
        self.panel_ip = panel_ip


@pytest.mark.parametrize(
    ("awg_ip", "panel_ip", "expected", "local"),
    [
        ("10.66.0.11", None, "10.66.0.1", False),  # old topology: the hub address
        ("10.99.3.1", "10.99.3.222", "10.99.3.222", False),
        ("10.99.5.1", "10.99.5.221", "10.99.5.221", False),
        ("10.99.5.1", "", "10.66.0.1", False),  # empty counts as unset
        ("127.0.0.1", None, "127.0.0.1", True),
        ("127.0.0.1", "127.0.0.1", "127.0.0.1", True),
        (" 127.0.0.1 ", None, "127.0.0.1", True),
        ("127.0.0.2", None, "10.66.0.1", False),
        ("not-an-ip", None, "10.66.0.1", False),
    ],
)
def test_panel_ip_for_table(awg_ip: str, panel_ip: str | None, expected: str, local: bool) -> None:
    node = _N(awg_ip, panel_ip)
    assert nodes.panel_ip_for(node, make_settings()) == expected
    assert nodes.is_local_node(node) is local


# --- domain validation matrix -------------------------------------------------------------------


@pytest.mark.parametrize(
    "awg_ip",
    ["10.99.3.1", "10.99.3.254", "10.99.5.1", "10.66.0.11", "10.99.3.2"],
)
async def test_awg_ip_inside_any_allowed_subnet_is_accepted(
    session: AsyncSession, awg_ip: str
) -> None:
    assert (await add_node(session, awg_ip=awg_ip)).awg_ip == awg_ip


@pytest.mark.parametrize(
    "awg_ip",
    [
        "10.99.4.1",  # between the two tunnels
        "10.99.3.0",  # network address
        "10.99.3.255",  # broadcast address
        "10.66.0.1",  # hub
        "10.66.0.200",  # probe
        "127.0.0.2",  # only 127.0.0.1 is the loopback node
        "127.1.1.1",
        "0.0.0.0",  # noqa: S104
        "192.168.1.1",
        "8.8.8.8",
        "::1",
    ],
)
async def test_awg_ip_outside_or_reserved_is_refused(session: AsyncSession, awg_ip: str) -> None:
    with pytest.raises(ValidationError) as err:
        await add_node(session, awg_ip=awg_ip)
    assert err.value.field == "awg_ip"


async def test_the_error_names_the_allowed_subnets(session: AsyncSession) -> None:
    with pytest.raises(ValidationError) as err:
        await add_node(session, awg_ip="10.99.4.1")
    assert "10.66.0.0/24" in str(err.value) and "10.99.3.0/24" in str(err.value)


async def test_a_duplicate_awg_ip_is_refused(session: AsyncSession) -> None:
    await add_node(session)
    with pytest.raises(Conflict) as err:
        await add_node(session, name="node-b")
    assert err.value.field == "awg_ip"


async def test_one_loopback_node_only(session: AsyncSession) -> None:
    row = await add_node(session, name="local", awg_ip="127.0.0.1")
    assert (row.awg_ip, row.panel_ip) == ("127.0.0.1", None)
    with pytest.raises(Conflict) as err:
        await add_node(session, name="local-2", awg_ip="127.0.0.1")
    assert err.value.field == "awg_ip"
    # a second node cannot be moved to loopback either
    other = await add_node(session, name="node-b", awg_ip="10.99.5.1")
    with pytest.raises(Conflict):
        await nodes.update_node(session, other.id, actor=ACTOR, settings=MULTI, awg_ip="127.0.0.1")


async def test_loopback_works_with_the_default_settings(session: AsyncSession) -> None:
    row = await add_node(session, name="local", awg_ip="127.0.0.1", settings=make_settings())
    assert nodes.is_local_node(row)


@pytest.mark.parametrize(
    ("awg_ip", "panel_ip", "stored"),
    [
        ("10.99.3.1", "10.99.3.222", "10.99.3.222"),
        ("10.99.3.1", " 10.99.3.222 ", "10.99.3.222"),
        ("10.99.3.1", "", None),
        ("10.99.3.1", None, None),
        ("10.99.3.1", "10.99.3.254", "10.99.3.254"),
        ("10.99.3.1", "10.66.0.7", "10.66.0.7"),  # any allowed subnet
        ("127.0.0.1", "", None),
        ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
    ],
)
async def test_panel_ip_accepted(
    session: AsyncSession, awg_ip: str, panel_ip: str | None, stored: str | None
) -> None:
    row = await add_node(session, awg_ip=awg_ip, panel_ip=panel_ip)
    assert row.panel_ip == stored


@pytest.mark.parametrize(
    ("awg_ip", "panel_ip"),
    [
        ("10.99.3.1", "10.99.3.1"),  # equals awg_ip
        ("10.99.3.1", "10.99.4.5"),  # not in an allowed subnet
        ("10.99.3.1", "8.8.8.8"),  # public
        ("10.99.3.1", "127.0.0.1"),  # loopback for a normal node
        ("10.99.3.1", "224.0.0.1"),
        ("10.99.3.1", "0.0.0.0"),  # noqa: S104
        ("10.99.3.1", "169.254.1.1"),
        ("10.99.3.1", "fd00::1"),
        ("10.99.3.1", "abc"),
        ("10.99.3.1", 7),
        ("127.0.0.1", "10.99.3.222"),  # the loopback node sees the panel at 127.0.0.1
        ("127.0.0.1", "127.0.0.2"),
    ],
)
async def test_panel_ip_refused(session: AsyncSession, awg_ip: str, panel_ip: object) -> None:
    with pytest.raises(ValidationError) as err:
        await add_node(session, awg_ip=awg_ip, panel_ip=panel_ip)
    assert err.value.field == "panel_ip"


async def test_update_sets_changes_and_clears_panel_ip_with_an_audit_diff(
    session: AsyncSession,
) -> None:
    from tests.unit.test_domain_support import audit_rows

    row = await add_node(session)
    assert row.panel_ip is None
    row = await nodes.update_node(
        session, row.id, actor=ACTOR, settings=MULTI, panel_ip="10.99.3.222"
    )
    assert row.panel_ip == "10.99.3.222"
    row = await nodes.update_node(session, row.id, actor=ACTOR, settings=MULTI, panel_ip=None)
    assert row.panel_ip is None
    updates = [r for r in await audit_rows(session) if r.action == "node.update"]
    assert len(updates) == 2
    assert '"panel_ip"' in (updates[0].diff_json or "")
    # unchanged: no new audit row
    await nodes.update_node(session, row.id, actor=ACTOR, settings=MULTI, panel_ip="")
    assert len([r for r in await audit_rows(session) if r.action == "node.update"]) == 2


async def test_update_needs_settings_for_panel_ip(session: AsyncSession) -> None:
    row = await add_node(session)
    with pytest.raises(ValueError, match="settings"):
        await nodes.update_node(session, row.id, actor=ACTOR, panel_ip="10.99.3.222")


async def test_changing_awg_ip_revalidates_the_stored_panel_ip(session: AsyncSession) -> None:
    row = await add_node(session, panel_ip="10.99.3.222")
    with pytest.raises(ValidationError) as err:
        await nodes.update_node(session, row.id, actor=ACTOR, settings=MULTI, awg_ip="127.0.0.1")
    assert err.value.field == "panel_ip"
    moved = await nodes.update_node(
        session, row.id, actor=ACTOR, settings=MULTI, awg_ip="10.99.3.2"
    )
    assert (moved.awg_ip, moved.panel_ip) == ("10.99.3.2", "10.99.3.222")


# --- SSH guard ----------------------------------------------------------------------------------


def test_check_awg_ip_takes_one_network_or_a_sequence() -> None:
    one = ipaddress.IPv4Network("10.99.3.0/24")
    two = (one, ipaddress.IPv4Network("10.99.5.0/24"))
    assert ssh_args.check_awg_ip("10.99.3.1", one) == "10.99.3.1"
    assert ssh_args.check_awg_ip("10.99.5.1", two) == "10.99.5.1"
    for bad in ("10.99.5.1", "10.99.4.1", "10.99.3.0", "10.99.3.255"):
        with pytest.raises(InvalidArgument):
            ssh_args.check_awg_ip(bad, one)
    with pytest.raises(InvalidArgument):
        ssh_args.check_awg_ip("10.99.4.1", two)
    with pytest.raises(InvalidArgument):
        ssh_args.check_awg_ip("10.99.3.7", two, reserved=[ipaddress.IPv4Address("10.99.3.7")])


@pytest.mark.parametrize("ip", ["127.0.0.1", "127.0.0.2"])
def test_the_loopback_node_is_never_an_ssh_target(ip: str) -> None:
    # no allowed subnet (private ranges only) contains a loopback address
    with pytest.raises(InvalidArgument):
        ssh_args.check_awg_ip(ip, MULTI.net.allowed_subnets)


# --- migration 0002 -----------------------------------------------------------------------------


def test_migration_0002_adds_a_nullable_column_and_keeps_rows(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    create_empty_database(path)
    migrate.upgrade(path, "0001")
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO nodes(name, status, public_ipv4, awg_ip, tls_domain, created_at, updated_at)"
        " VALUES ('n', 'new', '8.8.8.8', '10.66.0.11', 'a.example.com', 1, 1)"
    )
    conn.commit()
    conn.close()
    assert migrate.current_revision(path) == "0001"
    assert migrate.pending_migrations(path)

    migrate.upgrade(path, "0002")

    assert migrate.current_revision(path) == "0002"
    conn = sqlite3.connect(path)
    try:
        cols = {r[1]: (r[2], r[3]) for r in conn.execute("PRAGMA table_info(nodes)")}
        assert cols["panel_ip"] == ("TEXT", 0)  # nullable
        assert conn.execute("SELECT name, awg_ip, panel_ip FROM nodes").fetchall() == [
            ("n", "10.66.0.11", None)
        ]
    finally:
        conn.close()


# --- CLI ----------------------------------------------------------------------------------------


@pytest.fixture
def cli_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(node_cmd, "_clock", lambda: FakeClock(1_800_000_000))
    config = tmp_path / "mtpanel.toml"
    config.write_text('env = "dev"\n[net]\nawg_subnets = ["10.99.3.0/24", "10.99.5.0/24"]\n')
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))


def run(db: Path, *args: str) -> tuple[int, str, str]:
    result = runner.invoke(node_cmd.app, [*args, "--db", str(db)])
    return result.exit_code, result.stdout, result.stderr


def panel_ips(db: Path) -> list[tuple[str, str | None]]:
    conn = sqlite3.connect(db)
    try:
        return list(conn.execute("SELECT name, panel_ip FROM nodes ORDER BY id"))
    finally:
        conn.close()


def add_args(name: str, awg: str, *extra: str) -> list[str]:
    return [
        "add", "--name", name, "--public-ipv4", "8.8.8.8", "--awg-ip", awg,
        "--tls-domain", "www.example.com", *extra,
    ]  # fmt: skip


def test_cli_add_with_panel_ip_and_set_panel_ip(migrated_db_path: Path, cli_env: None) -> None:
    code, out, err = run(
        migrated_db_path, *add_args("n1", "10.99.3.1", "--panel-ip", "10.99.3.222")
    )
    assert code == 0, (out, err)
    assert panel_ips(migrated_db_path) == [("n1", "10.99.3.222")]

    code, out, err = run(migrated_db_path, "set-panel-ip", "n1", "10.99.3.221")
    assert code == 0, (out, err)
    assert "10.99.3.221" in out
    assert panel_ips(migrated_db_path) == [("n1", "10.99.3.221")]
    assert "10.99.3.221" in run(migrated_db_path, "show", "n1")[1]

    code, out, _ = run(migrated_db_path, "set-panel-ip", "n1", "--clear")
    assert code == 0 and "hub address" in out
    assert panel_ips(migrated_db_path) == [("n1", None)]


@pytest.mark.parametrize(
    "argv",
    [["n1"], ["n1", "10.99.3.222", "--clear"], ["nope", "10.99.3.222"]],
)
def test_cli_set_panel_ip_usage_errors(
    migrated_db_path: Path, cli_env: None, argv: list[str]
) -> None:
    run(migrated_db_path, *add_args("n1", "10.99.3.1"))
    code, _, err = run(migrated_db_path, "set-panel-ip", *argv)
    assert code == 2 and err.startswith("error:")
    assert panel_ips(migrated_db_path) == [("n1", None)]


@pytest.mark.parametrize("bad", ["10.99.3.1", "10.99.4.9", "8.8.8.8", "127.0.0.1", "x"])
def test_cli_set_panel_ip_refuses_bad_values(
    migrated_db_path: Path, cli_env: None, bad: str
) -> None:
    run(migrated_db_path, *add_args("n1", "10.99.3.1"))
    code, _, err = run(migrated_db_path, "set-panel-ip", "n1", bad)
    assert code == 2 and "panel_ip" in err
    assert panel_ips(migrated_db_path) == [("n1", None)]


def test_cli_loopback_node(migrated_db_path: Path, cli_env: None) -> None:
    assert run(migrated_db_path, *add_args("local", "127.0.0.1"))[0] == 0
    code, _, err = run(migrated_db_path, *add_args("local2", "127.0.0.1"))
    assert code == 1 and err.startswith("error: awg_ip:")
    code, _, err = run(migrated_db_path, *add_args("local3", "127.0.0.2"))
    assert code == 2 and err.startswith("error: awg_ip:")
    code, _, err = run(
        migrated_db_path, *add_args("local4", "127.0.0.1", "--panel-ip", "10.99.3.222")
    )
    assert code != 0 and "panel_ip" in err
    assert panel_ips(migrated_db_path) == [("local", None)]


# --- shadow / cutover scripts ------------------------------------------------------------------


def whitelist(text: str) -> list[str]:
    server = tomllib.loads(text)["server"]
    api = server.get("api") or server["admin_api"]
    return list(api["whitelist"])


def test_shadow_patch_for_a_per_node_panel_address() -> None:
    result = patch_telemt_toml(
        SHADOW_LEGACY, hub_awg_ip="10.99.3.222", mirror_source_ips=[MIRROR], mirror_listen_port=8443
    )
    assert whitelist(result.new_text) == ["127.0.0.1/32", "10.99.3.222/32"]


def test_shadow_patch_for_the_loopback_node() -> None:
    result = patch_telemt_toml(
        SHADOW_LEGACY, hub_awg_ip="127.0.0.1", mirror_source_ips=[MIRROR], mirror_listen_port=8443
    )
    assert whitelist(result.new_text) == ["127.0.0.1/32"]
    assert '"127.0.0.1/32", "127.0.0.1/32"' not in result.new_text


@pytest.mark.parametrize("bad", ["127.0.0.2", "127.1.2.3", "0.0.0.0", "224.0.0.1", "x"])  # noqa: S104
def test_shadow_patch_still_refuses_other_non_routable_panel_addresses(bad: str) -> None:
    with pytest.raises(ShadowPatchError):
        patch_telemt_toml(
            SHADOW_LEGACY, hub_awg_ip=bad, mirror_source_ips=[MIRROR], mirror_listen_port=8443
        )


def test_cutover_layout_for_a_per_node_panel_address_and_the_loopback_node() -> None:
    def layout_whitelist(hub: str) -> list[str]:
        layout = plan_layout(
            CUTOVER_LEGACY, api=ApiSettings(auth_header="k" * 32, hub_awg_ip=hub, port=9091)
        )
        return whitelist(layout.root_text)

    assert layout_whitelist("10.99.5.221") == ["10.99.5.221/32", "127.0.0.1/32"]
    assert layout_whitelist("127.0.0.1") == ["127.0.0.1/32"]
    for bad in ("127.0.0.2", "0.0.0.0", "224.0.0.1"):  # noqa: S104
        with pytest.raises(LayoutError):
            layout_whitelist(bad)
