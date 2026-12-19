"""The migrated database matches the ``CREATE TABLE`` SQL of the design (sections 4.1-4.5).

The SQL is read straight out of the design document, executed in a scratch SQLite database,
and the result is compared with the database built by the migration: columns (name, type,
order, defaults), primary keys, foreign keys, UNIQUE constraints, all indexes (including the
partial and expression ones), enum CHECK domains and WITHOUT ROWID. Phase-2 tables (4.6)
are excluded by construction.

Documented, deliberate differences (stricter than the design, never looser):

* a primary key column is always NOT NULL (the design's ``TEXT PRIMARY KEY`` columns of
  ``settings`` and ``admin_sessions`` would otherwise accept NULL in a rowid table);
* constraints are named and CHECKs are table-level rather than inline.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
DESIGN_CANDIDATES = (
    ROOT / "docs" / "design" / "architecture.ru.md",
    ROOT / "docs" / "design" / "architecture.md",
)

Schema = dict[str, dict[str, Any]]


def _sql_blocks(document: Path) -> list[str]:
    text = document.read_text(encoding="utf-8")
    start = re.search(r"^### 4\.1\b", text, re.MULTILINE)
    end = re.search(r"^### 4\.6\b", text, re.MULTILINE)
    assert start is not None, f"cannot locate design section 4.1 in {document.name}"
    assert end is not None, f"cannot locate design section 4.6 in {document.name}"
    blocks = re.findall(r"```sql\n(.*?)```", text[start.start() : end.start()], re.DOTALL)
    assert len(blocks) == 5, "expected one SQL block per design section 4.1-4.5"
    return blocks


def _design_sql() -> str:
    for candidate in DESIGN_CANDIDATES:
        if candidate.is_file():
            return "\n".join(_sql_blocks(candidate))
    pytest.skip("design document not present")


def _strip_comments(sql: str) -> str:
    return re.sub(r"--[^\n]*", "", sql)


def _flat(sql: str) -> str:
    return re.sub(r"\s+", "", _strip_comments(sql)).lower()


def _introspect(conn: sqlite3.Connection) -> Schema:
    schema: Schema = {}
    tables = [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' AND name != 'alembic_version' ORDER BY name"
        )
    ]
    without_rowid = {
        row[1] for row in conn.execute("PRAGMA table_list") if row[0] == "main" and row[4] == 1
    }
    for name in tables:
        columns = []
        for _cid, col, col_type, notnull, default, pk in conn.execute(f"PRAGMA table_info({name})"):
            # PK columns are compared separately (see the module docstring).
            columns.append((col, col_type.upper(), None if pk else notnull, default, pk))
        sql = _strip_comments(
            conn.execute("SELECT sql FROM sqlite_master WHERE name = ?", (name,)).fetchone()[0]
        )
        checks = re.findall(r"check\s*\(\s*(\w+)\s+in\s*\(([^)]*)\)\s*\)", sql, re.IGNORECASE)
        assert len(checks) == len(re.findall(r"\bcheck\b", sql, re.IGNORECASE)), (
            f"{name}: a CHECK that is not a plain enum domain; extend this test"
        )
        uniques = set()
        for _seq, index_name, _unique, origin, _partial in conn.execute(
            f"PRAGMA index_list({name})"
        ):
            if origin == "u":
                uniques.add(tuple(r[2] for r in conn.execute(f"PRAGMA index_info({index_name})")))
        schema[name] = {
            "columns": columns,
            "foreign_keys": {
                (row[3], row[2], row[4]) for row in conn.execute(f"PRAGMA foreign_key_list({name})")
            },
            "uniques": uniques,
            "checks": {
                (col.lower(), frozenset(re.findall(r"'([^']*)'", values))) for col, values in checks
            },
            "without_rowid": name in without_rowid,
        }
    return schema


def _index_sql(conn: sqlite3.Connection) -> dict[str, str]:
    return {
        name: _flat(sql)
        for name, sql in conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL"
        )
    }


@pytest.fixture(scope="module")
def design_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.executescript(_design_sql())
    return conn


@pytest.fixture
def migrated(migrated_db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(migrated_db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def test_the_english_translation_carries_the_same_schema_sql() -> None:
    """The Russian original may be retired later; the English copy must not have drifted."""
    if not all(candidate.is_file() for candidate in DESIGN_CANDIDATES):
        pytest.skip("only one of the two design documents is present")
    russian, english = (_sql_blocks(candidate) for candidate in DESIGN_CANDIDATES)
    assert [_flat(block) for block in english] == [_flat(block) for block in russian]


def test_the_design_sql_was_actually_extracted(design_db: sqlite3.Connection) -> None:
    names = set(_introspect(design_db))
    assert len(names) == 36
    assert {"users", "plans", "rollouts", "node_user_state", "backups"} <= names
    assert "tg_accounts" not in names


def test_same_set_of_tables(design_db: sqlite3.Connection, migrated: sqlite3.Connection) -> None:
    assert set(_introspect(migrated)) == set(_introspect(design_db))


def test_columns_defaults_and_order_match_the_design(
    design_db: sqlite3.Connection, migrated: sqlite3.Connection
) -> None:
    expected, actual = _introspect(design_db), _introspect(migrated)
    for table, spec in expected.items():
        assert actual[table]["columns"] == spec["columns"], table


def test_primary_key_columns_are_never_null(migrated: sqlite3.Connection) -> None:
    for table, spec in _introspect(migrated).items():
        for column in spec["columns"]:
            if column[4]:  # pk position
                row = migrated.execute(
                    f"SELECT \"notnull\" FROM pragma_table_info('{table}') WHERE name = ?",
                    (column[0],),
                ).fetchone()
                assert row[0] == 1, (table, column[0])


def test_foreign_keys_match_the_design(
    design_db: sqlite3.Connection, migrated: sqlite3.Connection
) -> None:
    expected, actual = _introspect(design_db), _introspect(migrated)
    for table, spec in expected.items():
        assert actual[table]["foreign_keys"] == spec["foreign_keys"], table


def test_unique_constraints_match_the_design(
    design_db: sqlite3.Connection, migrated: sqlite3.Connection
) -> None:
    expected, actual = _introspect(design_db), _introspect(migrated)
    for table, spec in expected.items():
        assert actual[table]["uniques"] == spec["uniques"], table


def test_enum_check_domains_match_the_design(
    design_db: sqlite3.Connection, migrated: sqlite3.Connection
) -> None:
    expected, actual = _introspect(design_db), _introspect(migrated)
    total = 0
    for table, spec in expected.items():
        assert actual[table]["checks"] == spec["checks"], table
        total += len(spec["checks"])
    assert total == 24  # every CHECK of the design is present


def test_without_rowid_matches_the_design(
    design_db: sqlite3.Connection, migrated: sqlite3.Connection
) -> None:
    expected, actual = _introspect(design_db), _introspect(migrated)
    for table, spec in expected.items():
        assert actual[table]["without_rowid"] == spec["without_rowid"], table
    assert sum(spec["without_rowid"] for spec in actual.values()) == 8


def test_every_index_matches_the_design_statement(
    design_db: sqlite3.Connection, migrated: sqlite3.Connection
) -> None:
    expected, actual = _index_sql(design_db), _index_sql(migrated)
    assert actual.keys() == expected.keys()
    for name, sql in expected.items():
        assert actual[name] == sql, name
    # partial, unique and expression indexes are all among them
    assert sum("where" in sql for sql in expected.values()) == 8
    assert any("((1))" in sql for sql in expected.values())
