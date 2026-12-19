# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""``mtpanel node set-layout`` (sync tests: the CLI runs its own loop)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mtpanel.cli_cmds import node as node_cmd
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.timeutil import FakeClock
from tests.unit.test_node_mode_support import NOW, mk_node

runner = CliRunner()
CLOCK_AT = NOW + 600


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock(CLOCK_AT)
    monkeypatch.setattr(node_cmd, "_clock", lambda: fake)
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)
    return fake


def seed(db: Path, *, mode: str, layout: str, status: str = "active") -> None:
    async def main() -> None:
        engine = make_engine(db)
        try:
            sm = make_sessionmaker(engine)
            async with write_tx(sm) as s:
                await mk_node(s, "alpha", mode=mode, layout=layout, status=status)
        finally:
            await engine.dispose()

    asyncio.run(main())


def invoke(db: Path, *args: str) -> tuple[int, str, str]:
    result = runner.invoke(node_cmd.app, [*args, "--db", str(db)])
    return result.exit_code, result.stdout, result.stderr


def rows(db: Path, sql: str) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(db)
    try:
        return list(conn.execute(sql))
    finally:
        conn.close()


def layout(db: Path) -> str:
    return str(rows(db, "SELECT layout FROM nodes WHERE name='alpha'")[0][0])


def audits(db: Path) -> list[tuple[Any, ...]]:
    return rows(
        db,
        "SELECT actor, entity_type, entity_id, diff_json FROM audit_log WHERE action='node.layout'",
    )


@pytest.fixture
def db(migrated_db_path: Path) -> Path:
    return migrated_db_path


def test_happy_path_audit_and_show(db: Path) -> None:
    seed(db, mode="managed", layout="legacy")
    code, out, _ = invoke(db, "set-layout", "alpha", "managed", "--yes")
    assert code == 0
    assert out.strip() == "alpha: layout legacy -> managed"
    assert layout(db) == "managed"
    (audit,) = audits(db)
    assert audit[0] == "cli" and audit[1] == "node"
    assert json.loads(audit[3]) == {
        "layout": {"from": "legacy", "to": "managed"},
        "reason": "set by hand",
    }
    code, out, _ = invoke(db, "show", "alpha")
    assert code == 0
    assert any(line.split() == ["layout", "managed"] for line in out.splitlines())


def test_legacy_allowed_for_observed_node(db: Path) -> None:
    seed(db, mode="observe", layout="managed")
    code, out, _ = invoke(db, "set-layout", "alpha", "legacy", "--yes")
    assert code == 0 and out.strip() == "alpha: layout managed -> legacy"
    assert layout(db) == "legacy"


def test_noop_exits_zero_without_audit(db: Path) -> None:
    seed(db, mode="managed", layout="managed")
    code, out, _ = invoke(db, "set-layout", "alpha", "managed", "--yes")
    assert code == 0 and "nothing to change" in out
    assert audits(db) == []


def test_requires_yes(db: Path) -> None:
    seed(db, mode="managed", layout="legacy")
    code, _, err = invoke(db, "set-layout", "alpha", "managed")
    assert code == 2 and "--yes" in err
    assert layout(db) == "legacy" and audits(db) == []


def test_unknown_node(db: Path) -> None:
    seed(db, mode="managed", layout="legacy")
    code, _, err = invoke(db, "set-layout", "nope", "managed", "--yes")
    assert code == 2 and "no node matches" in err
    assert layout(db) == "legacy" and audits(db) == []


def test_removed_node(db: Path) -> None:
    seed(db, mode="managed", layout="legacy", status="removed")
    code, _, err = invoke(db, "set-layout", "alpha", "managed", "--yes")
    assert code == 2 and "removed" in err
    assert layout(db) == "legacy" and audits(db) == []


def test_managed_layout_needs_managed_mode(db: Path) -> None:
    seed(db, mode="observe", layout="legacy")
    code, _, err = invoke(db, "set-layout", "alpha", "managed", "--yes")
    assert code == 2 and "switch-managed" in err
    assert layout(db) == "legacy" and audits(db) == []


def test_bad_layout_value(db: Path) -> None:
    seed(db, mode="managed", layout="legacy")
    code, _, _ = invoke(db, "set-layout", "alpha", "weird", "--yes")
    assert code == 2
    assert layout(db) == "legacy"
