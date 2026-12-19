# ruff: noqa: PT018  (compound asserts keep the failing operand readable; divider lines)
"""``mtpanel node switch-managed`` / ``switch-observe`` (sync tests: the CLI runs its own loop)."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mtpanel.cli_cmds import node as node_cmd
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.timeutil import FakeClock
from tests.unit.test_node_mode_support import NOW, mk_node, mk_state, mk_user, standard_node

runner = CliRunner()


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock(NOW)
    monkeypatch.setattr(node_cmd, "_clock", lambda: fake)
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)
    return fake


def seed(db: Path) -> None:
    async def main() -> None:
        engine = make_engine(db)
        try:
            sm = make_sessionmaker(engine)
            async with write_tx(sm) as s:
                node, _ = await standard_node(s)
                late = await mk_user(s, "late", expires_at=NOW - 3600)
                await mk_state(s, node, late, obs="enabled_but_expired")
        finally:
            await engine.dispose()

    asyncio.run(main())


def invoke(db: Path, *args: str) -> tuple[int, str, str]:
    result = runner.invoke(node_cmd.app, [*args, "--db", str(db)])
    return result.exit_code, result.stdout, result.stderr


def rows(db: Path, sql: str, *params: Any) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(db)
    try:
        return list(conn.execute(sql, params))
    finally:
        conn.close()


def mode(db: Path) -> str:
    return str(rows(db, "SELECT mode FROM nodes WHERE name='alpha'")[0][0])


def test_show_prints_the_expected_list_and_changes_nothing(migrated_db_path: Path) -> None:
    seed(migrated_db_path)
    code, out, _ = invoke(migrated_db_path, "switch-managed", "alpha", "--show")
    assert code == 0
    assert "ready: yes" in out
    assert "expire_disable:late" in out and "probe_create:_probe" in out
    assert mode(migrated_db_path) == "observe"


def test_confirm_all_expected(migrated_db_path: Path) -> None:
    seed(migrated_db_path)
    code, out, err = invoke(migrated_db_path, "switch-managed", "alpha", "--confirm-all-expected")
    assert code == 0, err
    assert "2 confirmed changes" in out
    assert mode(migrated_db_path) == "managed"
    again = invoke(migrated_db_path, "switch-managed", "alpha", "--confirm-all-expected")
    assert again[0] == 0 and "already managed" in again[1]


def test_confirm_list_file_must_match(migrated_db_path: Path, tmp_path: Path) -> None:
    seed(migrated_db_path)
    good = tmp_path / "good.txt"
    good.write_text("# confirmed\nexpire_disable:late\nprobe_create:_probe\n")
    bad = tmp_path / "bad.txt"
    bad.write_text("expire_disable:late\n")
    code, _, err = invoke(migrated_db_path, "switch-managed", "alpha", "--confirm-list", str(bad))
    assert code == 1 and "не совпадает" in err
    assert mode(migrated_db_path) == "observe"
    code, _out, err = invoke(
        migrated_db_path, "switch-managed", "alpha", "--confirm-list", str(good)
    )
    assert code == 0, err
    assert mode(migrated_db_path) == "managed"


def test_exactly_one_confirmation_option(migrated_db_path: Path, tmp_path: Path) -> None:
    seed(migrated_db_path)
    assert invoke(migrated_db_path, "switch-managed", "alpha")[0] == 2
    f = tmp_path / "x.txt"
    f.write_text("")
    both = invoke(
        migrated_db_path,
        "switch-managed",
        "alpha",
        "--confirm-all-expected",
        "--confirm-list",
        str(f),
    )
    assert both[0] == 2
    missing = invoke(
        migrated_db_path, "switch-managed", "alpha", "--confirm-list", str(tmp_path / "nope.txt")
    )
    assert missing[0] == 2 and "cannot read" in missing[2]
    assert mode(migrated_db_path) == "observe"


def test_unknown_node_and_back_to_observe(migrated_db_path: Path) -> None:
    seed(migrated_db_path)
    assert invoke(migrated_db_path, "switch-managed", "nope", "--confirm-all-expected")[0] == 2
    assert invoke(migrated_db_path, "switch-observe", "nope")[0] == 2
    invoke(migrated_db_path, "switch-managed", "alpha", "--confirm-all-expected")
    code, out, _ = invoke(migrated_db_path, "switch-observe", "alpha")
    assert code == 0 and "back to observe" in out
    assert mode(migrated_db_path) == "observe"
    code, out, _ = invoke(migrated_db_path, "switch-observe", "alpha")
    assert code == 0 and "nothing changed" in out
    actions = [r[0] for r in rows(migrated_db_path, "SELECT action FROM audit_log ORDER BY id")]
    assert actions.count("node.mode_managed") == 1 and actions.count("node.mode_observe") == 1
    assert rows(
        migrated_db_path, "SELECT DISTINCT actor FROM audit_log WHERE action LIKE 'node.mode%'"
    ) == [("cli",)]


def test_refusal_for_a_blocked_node(migrated_db_path: Path) -> None:
    async def blocked() -> None:
        engine = make_engine(migrated_db_path)
        try:
            async with write_tx(make_sessionmaker(engine)) as s:
                await mk_node(s, "alpha", status="paused")
        finally:
            await engine.dispose()

    asyncio.run(blocked())
    code, _, err = invoke(migrated_db_path, "switch-managed", "alpha", "--confirm-all-expected")
    assert code == 1 and err.strip()
    assert mode(migrated_db_path) == "observe"
