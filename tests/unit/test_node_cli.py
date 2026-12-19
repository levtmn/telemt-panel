# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""``mtpanel node``: add, list, show, start, pause, resume (design 1.3, 4.3, 12.2).

Sync tests on purpose: the commands run their own event loop (``asyncio.run``).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mtpanel.cli import app as root_app
from mtpanel.cli_cmds import node as node_cmd
from mtpanel.timeutil import FakeClock

runner = CliRunner()
T0 = 1_800_000_000

ADD_ARGS = (
    "--name",
    "node-a",
    "--public-ipv4",
    "8.8.8.8",
    "--awg-ip",
    "10.66.0.11",
    "--tls-domain",
    "www.example.com",
)


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    clock = FakeClock(T0)
    monkeypatch.setattr(node_cmd, "_clock", lambda: clock)
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)
    return clock


def invoke(db: Path, *args: str, input_text: str | None = None) -> tuple[int, str, str]:
    result = runner.invoke(node_cmd.app, [*args, "--db", str(db)], input=input_text)
    return result.exit_code, result.stdout, result.stderr


def ok(db: Path, *args: str, input_text: str | None = None) -> str:
    code, out, err = invoke(db, *args, input_text=input_text)
    assert code == 0, (args, out, err)
    return out


def rows(db: Path, sql: str, *params: object) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(db)
    try:
        return list(conn.execute(sql, params))
    finally:
        conn.close()


def add(db: Path, *extra: str, name: str = "node-a", awg: str = "10.66.0.11") -> str:
    return ok(db, "add", *add_args(name, awg), *extra)


def status_of(db: Path, name: str = "node-a") -> str:
    ((status,),) = rows(db, "SELECT status FROM nodes WHERE name = ?", name)
    return str(status)


def set_columns(db: Path, node_name: str, /, **columns: object) -> None:
    conn = sqlite3.connect(db)
    try:
        sets = ", ".join(f"{key} = ?" for key in columns)
        conn.execute(f"UPDATE nodes SET {sets} WHERE name = ?", [*columns.values(), node_name])
        conn.commit()
    finally:
        conn.close()


# --- wiring -------------------------------------------------------------------------------------


def test_the_group_is_discovered_by_the_root_cli() -> None:
    assert node_cmd.COMMAND_NAME == "node"
    result = runner.invoke(root_app, ["node", "--help"])
    assert result.exit_code == 0
    for command in ("list", "show", "start", "pause", "resume", "set-api-auth", "add"):
        assert command in result.output


def test_a_node_command_through_the_root_cli(migrated_db_path: Path) -> None:
    result = runner.invoke(root_app, ["node", "list", "--db", str(migrated_db_path)])
    assert result.exit_code == 0 and result.stdout.strip() == "no nodes"


# --- add ----------------------------------------------------------------------------------------


def test_add_registers_a_new_observing_candidate(migrated_db_path: Path) -> None:
    out = add(migrated_db_path)
    assert "added node 'node-a' (id 1): status new, mode observe, layout managed" in out
    assert "mtpanel node start 1" in out
    ((status, mode, layout, ipv4, awg, domain, api_port, ssh_port, created),) = rows(
        migrated_db_path,
        "SELECT status, mode, layout, public_ipv4, awg_ip, tls_domain, api_port, ssh_port, "
        "created_at FROM nodes",
    )
    assert (status, mode, layout) == ("new", "observe", "managed")
    assert (ipv4, awg, domain, api_port, ssh_port) == (
        "8.8.8.8",
        "10.66.0.11",
        "www.example.com",
        9091,
        22,
    )
    assert created == T0
    ((actor, action, entity_id),) = rows(
        migrated_db_path, "SELECT actor, action, entity_id FROM audit_log"
    )
    assert (actor, action, entity_id) == ("cli", "node.create", 1)
    assert rows(migrated_db_path, "SELECT count(*) FROM nodes WHERE api_auth_enc IS NOT NULL") == [
        (0,)
    ]


def test_add_takes_every_option(migrated_db_path: Path) -> None:
    add(
        migrated_db_path,
        "--layout",
        "legacy",
        "--api-port",
        "9191",
        "--ssh-port",
        "2222",
        "--public-ipv6",
        "2001:4860:4860::8888",
        "--listen-port",
        "8444",
        "--mirror-listen-port",
        "8445",
        "--ssh-user",
        "ops",
        "--notes",
        "adopted from the old panel",
    )
    ((layout, api, ssh, v6, listen, mirror, user, notes),) = rows(
        migrated_db_path,
        "SELECT layout, api_port, ssh_port, public_ipv6, listen_port, mirror_listen_port, "
        "ssh_user, notes FROM nodes",
    )
    assert (layout, api, ssh, v6, listen, mirror, user, notes) == (
        "legacy",
        9191,
        2222,
        "2001:4860:4860::8888",
        8444,
        8445,
        "ops",
        "adopted from the old panel",
    )


def test_add_layout_is_checked_by_the_command_line(migrated_db_path: Path) -> None:
    code, _, _ = invoke(migrated_db_path, "add", *ADD_ARGS, "--layout", "weird")
    assert code == 2
    assert rows(migrated_db_path, "SELECT count(*) FROM nodes") == [(0,)]


@pytest.mark.parametrize(
    ("option", "value", "needle"),
    [
        ("--name", "Bad Name", "name"),
        ("--name", "", "name"),
        ("--public-ipv4", "10.0.0.5", "public_ipv4"),
        ("--public-ipv4", "not-an-ip", "public_ipv4"),
        ("--awg-ip", "192.168.1.5", "awg_ip"),
        ("--awg-ip", "10.66.0.1", "awg_ip"),
        ("--awg-ip", "10.66.0.200", "awg_ip"),
        ("--tls-domain", "localhost", "tls_domain"),
        ("--tls-domain", "bad_domain.example.com", "tls_domain"),
        ("--api-port", "0", "api_port"),
        ("--api-port", "70000", "api_port"),
        ("--ssh-port", "443", "ssh_port"),
        ("--public-ipv6", "fe80::1", "public_ipv6"),
        ("--ssh-user", "Root User", "ssh_user"),
    ],
)
def test_add_refuses_what_the_web_form_refuses(
    migrated_db_path: Path, option: str, value: str, needle: str
) -> None:
    args = list(ADD_ARGS)
    if option in args:
        args[args.index(option) + 1] = value
    else:
        args += [option, value]
    code, out, err = invoke(migrated_db_path, "add", *args)
    assert code == 2, (out, err)
    assert err.startswith(f"error: {needle}:"), err
    assert rows(migrated_db_path, "SELECT count(*) FROM nodes") == [(0,)]
    assert rows(migrated_db_path, "SELECT count(*) FROM audit_log") == [(0,)]


def add_args(name: str = "node-a", awg: str = "10.66.0.11") -> list[str]:
    args = list(ADD_ARGS)
    args[1], args[5] = name, awg
    return args


def test_add_refuses_a_duplicate_name_or_address(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    code, _, err = invoke(migrated_db_path, "add", *add_args(name="node-a", awg="10.66.0.12"))
    assert code == 1 and err.startswith("error: name:")
    code, _, err = invoke(migrated_db_path, "add", *add_args(name="node-b", awg="10.66.0.11"))
    assert code == 1 and err.startswith("error: awg_ip:")
    assert rows(migrated_db_path, "SELECT count(*) FROM nodes") == [(1,)]


def test_add_uses_the_configured_awg_subnet(
    migrated_db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "mtpanel.toml"
    config.write_text(
        'env = "dev"\n[net]\nawg_subnet = "10.77.0.0/24"\nhub_awg_ip = "10.77.0.1"\n'
        'probe_awg_ip = "10.77.0.200"\n'
    )
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))
    code, _, err = invoke(migrated_db_path, "add", *ADD_ARGS)  # 10.66.0.11 is outside now
    assert code == 2 and err.startswith("error: awg_ip:")
    args = list(ADD_ARGS)
    args[5] = "10.77.0.11"
    assert invoke(migrated_db_path, "add", *args)[0] == 0


def test_add_cleans_control_characters_of_the_notes_for_the_terminal(
    migrated_db_path: Path,
) -> None:
    code, _, err = invoke(migrated_db_path, "add", *ADD_ARGS, "--notes", "bad\x07note")
    assert code == 2 and "\x07" not in err


# --- list ---------------------------------------------------------------------------------------


def test_list_of_an_empty_registry(migrated_db_path: Path) -> None:
    assert ok(migrated_db_path, "list").strip() == "no nodes"


def test_list_shows_the_columns_sorted_by_name(migrated_db_path: Path) -> None:
    add(migrated_db_path, name="node-b", awg="10.66.0.12")
    add(migrated_db_path, "--layout", "legacy", name="node-a", awg="10.66.0.11")
    lines = ok(migrated_db_path, "list").splitlines()
    assert lines[0].split() == ["ID", "NAME", "STATUS", "MODE", "LAYOUT", "AWG_IP", "LAST_POLL"]
    assert lines[1].split() == ["2", "node-a", "new", "observe", "legacy", "10.66.0.11", "never"]
    assert lines[2].split() == ["1", "node-b", "new", "observe", "managed", "10.66.0.12", "never"]
    assert len(lines) == 3


@pytest.mark.parametrize(
    ("age", "text"),
    [
        (0, "0s ago"),
        (59, "59s ago"),
        (60, "1m ago"),
        (3599, "59m ago"),
        (3600, "1h ago"),
        (86399, "23h ago"),
        (86400, "1d ago"),
        (3 * 86400 + 5, "3d ago"),
        (-30, "0s ago"),  # a poll "from the future" (clock skew) is not a negative age
    ],
)
def test_list_shows_the_age_of_the_last_poll(migrated_db_path: Path, age: int, text: str) -> None:
    add(migrated_db_path)
    set_columns(migrated_db_path, "node-a", last_fast_poll_ok_at=T0 - age)
    assert ok(migrated_db_path, "list").splitlines()[1].split()[-2:] == text.split()


def test_list_uses_the_later_of_the_two_polls(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    set_columns(
        migrated_db_path, "node-a", last_fast_poll_ok_at=T0 - 7200, last_full_poll_ok_at=T0 - 120
    )
    assert ok(migrated_db_path, "list").splitlines()[1].endswith("2m ago")


def test_list_hides_removed_nodes_unless_asked(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    set_columns(migrated_db_path, "node-a", status="removed")
    assert ok(migrated_db_path, "list").strip() == "no nodes"
    assert "removed" in ok(migrated_db_path, "list", "--all")


def test_list_cleans_control_characters(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    set_columns(migrated_db_path, "node-a", name="evil\x1b[31mred\nnewline")
    out = ok(migrated_db_path, "list")
    assert "\x1b" not in out and len(out.splitlines()) == 2


# --- show ---------------------------------------------------------------------------------------


def fields(out: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in out.splitlines():
        key, _, value = line.partition("  ")
        parsed[key.strip()] = value.strip()
    return parsed


def test_show_by_name_and_by_id(migrated_db_path: Path) -> None:
    add(migrated_db_path, "--notes", "primary")
    by_name = fields(ok(migrated_db_path, "show", "node-a"))
    assert by_name == fields(ok(migrated_db_path, "show", "1"))
    assert by_name["name"] == "node-a" and by_name["status"] == "new"
    assert by_name["awg_ip"] == "10.66.0.11" and by_name["notes"] == "primary"
    assert by_name["api_auth"] == "not set"
    assert by_name["actions"] == "start"
    assert by_name["created"] == "0s ago" and by_name["last_fast_poll"] == "never"


@pytest.mark.parametrize(
    ("status", "actions"),
    [
        ("new", "start"),
        ("active", "pause"),
        ("error", "pause"),
        ("paused", "resume"),
        ("provisioning", "none"),
        ("removed", "none"),
    ],
)
def test_show_lists_the_actions_that_make_sense(
    migrated_db_path: Path, status: str, actions: str
) -> None:
    add(migrated_db_path)
    set_columns(migrated_db_path, "node-a", status=status)
    assert fields(ok(migrated_db_path, "show", "node-a"))["actions"] == actions


def test_show_never_prints_the_api_key_or_hostile_text(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    set_columns(
        migrated_db_path,
        "node-a",
        api_auth_enc=b"opaque-ciphertext-bytes",
        api_auth_prev_enc=b"older-ciphertext-bytes",
        last_poll_error="boom \x1b[2J Bearer 00112233445566778899aabbccddeeff",
        notes="line1\nline2\x1b]0;title\x07",
        telemt_version="3.5.11",
        fast_fail_streak=3,
        paused_at=T0 - 90,
    )
    out = ok(migrated_db_path, "show", "node-a")
    parsed = fields(out)
    assert parsed["api_auth"] == "set (previous key kept)"
    assert parsed["telemt_version"] == "3.5.11" and parsed["fail_streak"] == "3"
    assert parsed["paused_at"] == "1m ago"
    assert "opaque-ciphertext" not in out and "older-ciphertext" not in out
    assert "00112233445566778899aabbccddeeff" not in out
    assert "\x1b" not in out and "\x07" not in out
    assert len(out.splitlines()) == 24  # one line per field: hostile newlines did not add lines


def test_show_unknown_node(migrated_db_path: Path) -> None:
    code, out, err = invoke(migrated_db_path, "show", "ghost")
    assert (code, out) == (2, "")
    assert err.strip() == "error: no node matches 'ghost'"


# --- start / pause / resume ---------------------------------------------------------------------


def test_start_pause_resume_cycle(migrated_db_path: Path, clock: FakeClock) -> None:
    add(migrated_db_path)
    assert (
        ok(migrated_db_path, "start", "node-a").strip()
        == "node 'node-a' (id 1): observation started (new -> active)"
    )
    assert status_of(migrated_db_path) == "active"
    clock.advance(100)
    assert "polling paused (active -> paused)" in ok(migrated_db_path, "pause", "1")
    ((status, paused_at),) = rows(migrated_db_path, "SELECT status, paused_at FROM nodes")
    assert (status, paused_at) == ("paused", T0 + 100)
    assert "polling resumed (paused -> active)" in ok(migrated_db_path, "resume", "node-a")
    ((status, paused_at),) = rows(migrated_db_path, "SELECT status, paused_at FROM nodes")
    assert (status, paused_at) == ("active", None)
    audit = rows(migrated_db_path, "SELECT actor, action, at FROM audit_log ORDER BY id")
    assert [(a, b) for a, b, _ in audit] == [
        ("cli", "node.create"),
        ("cli", "node.observe_start"),
        ("cli", "node.observe_pause"),
        ("cli", "node.observe_resume"),
    ]
    assert audit[2][2] == T0 + 100


@pytest.mark.parametrize(
    ("command", "text"),
    [
        ("start", "already observed; nothing changed"),
        ("resume", "not paused; nothing changed"),
    ],
)
def test_repeated_actions_report_no_change(migrated_db_path: Path, command: str, text: str) -> None:
    add(migrated_db_path)
    ok(migrated_db_path, "start", "node-a")
    assert text in ok(migrated_db_path, command, "node-a")
    assert text in ok(migrated_db_path, command, "node-a")
    assert rows(
        migrated_db_path, "SELECT count(*) FROM audit_log WHERE action LIKE 'node.observe%'"
    ) == [(1,)]


def test_pause_twice(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    ok(migrated_db_path, "start", "node-a")
    ok(migrated_db_path, "pause", "node-a")
    assert "already paused; nothing changed" in ok(migrated_db_path, "pause", "node-a")


@pytest.mark.parametrize(
    ("status", "command", "needle"),
    [
        ("new", "pause", "not being observed yet"),
        ("new", "resume", "not being observed yet"),
        ("provisioning", "start", "being provisioned"),
        ("removed", "start", "removed from the registry"),
        ("removed", "pause", "removed from the registry"),
        ("removed", "resume", "removed from the registry"),
    ],
)
def test_refused_transitions_exit_1_with_an_english_message(
    migrated_db_path: Path, status: str, command: str, needle: str
) -> None:
    add(migrated_db_path)
    set_columns(migrated_db_path, "node-a", status=status)
    code, out, err = invoke(migrated_db_path, command, "node-a")
    assert (code, out) == (1, "")
    assert err.startswith("error: ") and needle in err
    assert not any("Ѐ" <= ch <= "ӿ" for ch in err)  # no Russian leaks into the CLI
    assert status_of(migrated_db_path) == status
    assert rows(
        migrated_db_path, "SELECT count(*) FROM audit_log WHERE action LIKE 'node.observe%'"
    ) == [(0,)]


@pytest.mark.parametrize("command", ["start", "pause", "resume"])
def test_unknown_nodes_exit_2(migrated_db_path: Path, command: str) -> None:
    add(migrated_db_path)
    for ref in ("ghost", "99", "id:99", "name:ghost", "", "1" * 30):
        code, out, err = invoke(migrated_db_path, command, ref)
        assert (code, out) == (2, ""), ref
        assert err.startswith("error: no node matches"), (ref, err)
    assert status_of(migrated_db_path) == "new"


def test_an_ambiguous_reference_exits_2_and_the_prefixes_settle_it(
    migrated_db_path: Path,
) -> None:
    add(migrated_db_path, name="node-a", awg="10.66.0.11")
    add(migrated_db_path, name="node-b", awg="10.66.0.12")
    set_columns(migrated_db_path, "node-b", name="1")  # node 2 is named like node 1's id
    code, out, err = invoke(migrated_db_path, "start", "1")
    assert (code, out) == (2, "")
    assert "ambiguous" in err and "id:1" in err and "name:1" in err
    assert (
        status_of(migrated_db_path, "node-a") == "new" and status_of(migrated_db_path, "1") == "new"
    )
    ok(migrated_db_path, "start", "name:1")
    assert status_of(migrated_db_path, "1") == "active"
    assert status_of(migrated_db_path, "node-a") == "new"
    ok(migrated_db_path, "start", "id:1")
    assert status_of(migrated_db_path, "node-a") == "active"


def test_start_without_a_usable_api_address_exits_1(migrated_db_path: Path) -> None:
    add(migrated_db_path)
    set_columns(migrated_db_path, "node-a", api_port=0)
    code, _, err = invoke(migrated_db_path, "start", "node-a")
    assert code == 1 and "API address" in err
    assert status_of(migrated_db_path) == "new"


def test_start_works_for_a_node_without_an_api_key(migrated_db_path: Path) -> None:
    add(migrated_db_path, "--layout", "legacy")
    ok(migrated_db_path, "start", "node-a")
    assert status_of(migrated_db_path) == "active"


# --- the database -------------------------------------------------------------------------------


def test_a_missing_database_is_a_one_line_error(tmp_path: Path) -> None:
    code, out, err = invoke(tmp_path / "missing.db", "list")
    assert code == 1 and out == ""
    assert err.startswith("error: database error:") and "Traceback" not in err
    assert len(err.strip().splitlines()) == 1


def test_a_database_without_the_schema_is_a_one_line_error(tmp_path: Path) -> None:
    empty = tmp_path / "empty.db"
    sqlite3.connect(empty).close()
    code, _, err = invoke(empty, "list")
    assert code == 1 and err.startswith("error: database error:")
    assert "Traceback" not in err
