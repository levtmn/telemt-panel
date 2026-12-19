# ruff: noqa: PT018
"""``mtpanel entry``: list, show, add, set, retire; exit codes; audit rows; no node writes.

Sync tests on purpose: the commands run their own event loop.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mtpanel.cli import app as root_app
from mtpanel.cli_cmds import entry as entry_cmd
from mtpanel.cli_cmds import node as node_cmd
from mtpanel.timeutil import FakeClock

runner = CliRunner()
T0 = 1_800_000_000


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    clock = FakeClock(T0)
    monkeypatch.setattr(entry_cmd, "_clock", lambda: clock)
    monkeypatch.setattr(node_cmd, "_clock", lambda: clock)
    config = tmp_path / "mtpanel.toml"
    config.write_text('env = "dev"\n[net]\nawg_subnets = ["10.99.3.0/24"]\n')
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))


def entry(db: Path, *args: str) -> tuple[int, str, str]:
    r = runner.invoke(entry_cmd.app, [*args, "--db", str(db)])
    return r.exit_code, r.stdout, r.stderr


def ok(db: Path, *args: str) -> str:
    code, out, err = entry(db, *args)
    assert code == 0, (args, out, err)
    return out


def add_node(db: Path, name: str = "node-a", ip: str = "8.8.8.8", awg: str = "10.99.3.1") -> None:
    r = runner.invoke(
        node_cmd.app,
        ["add", "--name", name, "--public-ipv4", ip, "--awg-ip", awg, "--tls-domain",
         "www.example.com", "--db", str(db)],
    )  # fmt: skip
    assert r.exit_code == 0, r.output


def rows(db: Path, sql: str, *params: object) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(db)
    try:
        return list(conn.execute(sql, params))
    finally:
        conn.close()


DIRECT = ("add", "--node", "node-a", "--kind", "direct", "--label", "Основной", "--host", "8.8.8.8")
FRONT = (
    "add", "--node", "node-a", "--kind", "mirror", "--label", "Фронт",
    "--host", "front.example.net", "--mirror-source-ip", "10.99.3.222",
)  # fmt: skip


@pytest.fixture
def db(migrated_db_path: Path) -> Path:
    add_node(migrated_db_path)
    return migrated_db_path


def _show(text: str) -> dict[str, str]:
    return {
        k: v.strip() for k, v in (line.split(None, 1) for line in text.splitlines() if " " in line)
    }


# --- add / list / show ----------------------------------------------------------------------


def test_add_direct_and_list(db: Path) -> None:
    out = ok(db, *DIRECT)
    assert "added entry point 'Основной' (id 1): direct" in out
    listing = ok(db, "list")
    assert "Основной" in listing and "8.8.8.8:443" in listing
    assert rows(db, "SELECT actor, action FROM audit_log WHERE action LIKE 'entry_point.%'") == [
        ("cli", "entry_point.create")
    ]
    assert rows(db, "SELECT tls_domain, in_links, probe_enabled FROM entry_points") == [
        ("www.example.com", 1, 1)
    ]


def test_two_names_on_one_front_address_through_the_cli(db: Path) -> None:
    ok(db, *DIRECT)
    code, _, err = entry(db, *DIRECT)  # the same host, port and (default) domain
    assert code != 0 and "уже есть" in err and "www.example.com" in err
    other = (*DIRECT[:6], "Второе имя", *DIRECT[7:], "--tls-domain", "Other.Example.com")
    assert "added entry point" in ok(db, *other)
    again = (*DIRECT[:6], "Третье", *DIRECT[7:], "--tls-domain", "OTHER.example.com")
    code, _, err = entry(db, *again)
    assert code != 0 and "other.example.com" in err
    assert rows(db, "SELECT host, port, tls_domain FROM entry_points ORDER BY id") == [
        ("8.8.8.8", 443, "www.example.com"),
        ("8.8.8.8", 443, "other.example.com"),
    ]
    code, _, err = entry(db, "set", "2", "--tls-domain", "www.example.com")
    assert code != 0 and "уже есть" in err


def test_production_mirror_with_a_tunnel_backend(db: Path) -> None:
    ok(
        db,
        *FRONT,
        "--backend-host",
        "10.99.3.1",
        "--backend-port",
        "8444",
        "--no-links",
        "--no-probe",
    )
    assert rows(
        db, "SELECT backend_host, backend_port, in_links, probe_enabled FROM entry_points"
    ) == [("10.99.3.1", 8444, 0, 0)]
    assert "10.99.3.1:8444" in ok(db, "list")
    shown = ok(db, "show", "1")
    assert _show(shown)["backend_host"] == "10.99.3.1"
    assert _show(shown)["effective_backend"] == "10.99.3.1:8444"


def test_default_backend_is_marked_in_the_listing(db: Path) -> None:
    ok(db, *FRONT)
    assert "8.8.8.8:8443 (default)" in ok(db, "list")
    assert _show(ok(db, "show", "1"))["effective_backend"] == "8.8.8.8:8443 (default)"


def test_list_filters_and_empty(db: Path, migrated_db_path: Path) -> None:
    assert ok(db, "list").strip() == "no entry points"
    add_node(db, "node-b", "1.1.1.1", "10.99.3.2")
    ok(db, *DIRECT)
    ok(db, "add", "--node", "node-b", "--kind", "direct", "--label", "B", "--host", "1.1.1.1")
    only_b = ok(db, "list", "--node", "node-b")
    assert "B" in only_b and "Основной" not in only_b
    code, _, err = entry(db, "list", "--node", "nope")
    assert code == 2 and "no node matches" in err


def test_set_changes_only_the_given_fields_and_can_clear(db: Path) -> None:
    ok(db, *FRONT, "--backend-host", "10.99.3.1", "--backend-port", "8444")
    ok(db, "set", "1", "--label", "Фронт 2", "--no-links")
    assert rows(db, "SELECT label, backend_host, backend_port, in_links FROM entry_points") == [
        ("Фронт 2", "10.99.3.1", 8444, 0)
    ]
    ok(db, "set", "1", "--backend-host", "", "--backend-port", "0")
    assert rows(db, "SELECT backend_host, backend_port FROM entry_points") == [(None, None)]
    diffs = [
        json.loads(r[0])
        for r in rows(db, "SELECT diff_json FROM audit_log WHERE action = 'entry_point.update'")
    ]
    assert len(diffs) == 2


def test_set_moves_to_another_node(db: Path) -> None:
    add_node(db, "node-b", "1.1.1.1", "10.99.3.2")
    ok(db, *DIRECT)
    ok(db, "set", "1", "--node", "node-b")
    assert rows(db, "SELECT node_id FROM entry_points") == [(2,)]


# --- errors -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("extra", "field"),
    [
        (("--backend-host", "8.8.8.8"), "backend_host"),  # direct with a backend
        (("--backend-port", "8444"), "backend_port"),
    ],
)
def test_direct_with_backend_is_refused(db: Path, extra: tuple[str, ...], field: str) -> None:
    code, _, err = entry(db, *DIRECT, *extra)
    assert code == 2 and f"{field}:" in err
    assert rows(db, "SELECT count(*) FROM entry_points") == [(0,)]


@pytest.mark.parametrize(
    ("extra", "field"),
    [
        (("--backend-host", "front.example.net"), "backend_host"),
        (("--backend-host", "127.0.0.1"), "backend_host"),
        (("--backend-host", "10.9.9.9"), "backend_host"),  # outside the allowed subnets
        (("--backend-host", "9.9.9.9"), "backend_host"),  # public, not the node's
        (("--backend-port", "0"), "backend_port"),
        (("--backend-port", "65536"), "backend_port"),
        (("--backend-port", "-1"), "backend_port"),
    ],
)
def test_mirror_validation_exit_codes(db: Path, extra: tuple[str, ...], field: str) -> None:
    code, _, err = entry(db, *FRONT, *extra)
    assert code == 2 and f"{field}:" in err


def test_unknown_node_unknown_entry_and_missing_mirror_ip(db: Path) -> None:
    code, _, err = entry(
        db, "add", "--node", "ghost", "--kind", "direct", "--label", "x", "--host", "8.8.8.8"
    )
    assert code == 2 and "no node matches" in err
    assert entry(db, "show", "99")[0] == 2
    assert entry(db, "set", "99", "--label", "x")[0] == 2
    code, _, err = entry(
        db, "add", "--node", "node-a", "--kind", "mirror", "--label", "m", "--host", "m.example.net"
    )
    assert code == 2 and "mirror_source_ip" in err


def test_duplicate_address_is_a_conflict(db: Path) -> None:
    ok(db, *DIRECT)
    code, _, err = entry(db, *DIRECT)
    assert code == 1 and "8.8.8.8:443" in err


def test_bad_kind_is_a_usage_error(db: Path) -> None:
    assert (
        entry(
            db,
            "add",
            "--node",
            "node-a",
            "--kind",
            "nope",
            "--label",
            "x",
            "--host",
            "h.example.com",
        )[0]
        == 2
    )


def test_set_without_options_is_a_usage_error(db: Path) -> None:
    ok(db, *DIRECT)
    code, _, err = entry(db, "set", "1")
    assert code == 2 and "nothing to change" in err


# --- retire -----------------------------------------------------------------------------------


def test_retire_needs_yes(db: Path) -> None:
    ok(db, *DIRECT)
    code, _, err = entry(db, "retire", "1")
    assert code == 2 and "--yes" in err
    assert rows(db, "SELECT retired_at FROM entry_points") == [(None,)]
    ok(db, "retire", "1", "--yes")
    assert rows(db, "SELECT retired_at FROM entry_points") == [(T0,)]
    assert "no entry points" in ok(db, "list")
    assert "retired" in ok(db, "list", "--all")
    code, _, err = entry(db, "retire", "1", "--yes")
    assert code == 1  # already retired
    assert entry(db, "retire", "99", "--yes")[0] == 2


# --- order and the "not for Russia" mark -------------------------------------------------------


def _three(db: Path) -> None:
    ok(db, *DIRECT)
    ok(db, *FRONT)
    ok(db, "add", "--node", "node-a", "--kind", "direct", "--label", "Третий", "--host", "8.8.4.4")


def _order(db: Path) -> list[tuple[int, int]]:
    return [
        (r[0], r[1])
        for r in rows(db, "SELECT id, sort_order FROM entry_points ORDER BY sort_order, id")
    ]


def test_ru_blocked_through_add_set_list_show_and_audit(db: Path) -> None:
    ok(db, *DIRECT, "--ru-blocked")
    assert rows(db, "SELECT ru_blocked FROM entry_points") == [(1,)]
    assert _show(ok(db, "show", "1"))["ru_blocked"] == "yes"
    header, line = ok(db, "list").splitlines()
    assert "NOT-RU" in header and line.split()[header.split().index("NOT-RU")] == "yes"
    ok(db, "set", "1", "--no-ru-blocked")
    assert rows(db, "SELECT ru_blocked FROM entry_points") == [(0,)]
    ok(db, "set", "1", "--ru-blocked")
    assert rows(db, "SELECT ru_blocked FROM entry_points") == [(1,)]
    diffs = [
        json.loads(d)
        for (d,) in rows(db, "SELECT diff_json FROM audit_log WHERE action = 'entry_point.update'")
    ]
    assert diffs == [
        {"ru_blocked": {"from": True, "to": False}},
        {"ru_blocked": {"from": False, "to": True}},
    ]


def test_ru_blocked_defaults_to_off(db: Path) -> None:
    ok(db, *DIRECT)
    assert rows(db, "SELECT ru_blocked FROM entry_points") == [(0,)]
    assert _show(ok(db, "show", "1"))["ru_blocked"] == "no"


def test_order_puts_the_listed_first_and_keeps_the_rest(db: Path) -> None:
    _three(db)
    out = ok(db, "order", "3", "1")
    assert "order of 3 entry points saved: 3 1 2" in out
    assert _order(db) == [(3, 10), (1, 20), (2, 30)]
    (audit,) = rows(db, "SELECT actor FROM audit_log WHERE action = 'entry_point.reorder'")
    assert audit == ("cli",)
    # the same order again changes nothing
    ok(db, "order", "3", "1", "2")
    assert len(rows(db, "SELECT id FROM audit_log WHERE action = 'entry_point.reorder'")) == 1


def test_order_with_every_id(db: Path) -> None:
    _three(db)
    ok(db, "order", "2", "3", "1")
    assert [r[0] for r in _order(db)] == [2, 3, 1]


@pytest.mark.parametrize(
    ("ids", "needle"),
    [
        (("1", "99"), "99"),  # unknown
        (("1", "1"), "дважды"),  # duplicate
        (("2", "3"), "3"),  # retired (see the test body)
    ],
)
def test_order_refuses_bad_ids_and_changes_nothing(
    db: Path, ids: tuple[str, ...], needle: str
) -> None:
    _three(db)
    if ids == ("2", "3"):
        ok(db, "retire", "3", "--yes")
    before = _order(db)
    code, _, err = entry(db, "order", *ids)
    assert code == 2 and needle in err
    assert _order(db) == before
    assert rows(db, "SELECT id FROM audit_log WHERE action = 'entry_point.reorder'") == []


def test_order_without_ids_is_a_usage_error(db: Path) -> None:
    assert entry(db, "order")[0] == 2


def test_order_is_in_the_command_help() -> None:
    r = runner.invoke(root_app, ["entry", "--help"])
    assert "order" in r.stdout


# --- registration -----------------------------------------------------------------------------


def test_registered_in_the_main_cli() -> None:
    r = runner.invoke(root_app, ["entry", "--help"])
    assert r.exit_code == 0
    for word in ("list", "show", "add", "set", "retire"):
        assert word in r.stdout


def test_output_never_holds_a_secret(db: Path) -> None:
    ok(db, *FRONT)
    text = ok(db, "list") + ok(db, "show", "1")
    assert "secret" not in text.lower()
