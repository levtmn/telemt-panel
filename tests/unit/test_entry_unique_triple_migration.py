"""Migration 0005 -> 0006: entry points are unique per ``(host, port, lower(tls_domain))`` (T14)."""

from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path

import pytest

from mtpanel.db import migrate
from mtpanel.db.engine import create_empty_database

_INSERT = (
    "INSERT INTO entry_points(node_id, kind, label, host, port, tls_domain, retired_at,"
    " created_at, updated_at) VALUES (1, 'direct', ?, ?, ?, ?, ?, 1, 1)"
)


def _database_at_0005(tmp_path: Path) -> Path:
    path = tmp_path / "old.db"
    create_empty_database(path)
    migrate.upgrade(path, "0005")
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO nodes(name, status, public_ipv4, awg_ip, tls_domain, created_at, updated_at)"
        " VALUES ('n', 'active', '8.8.8.8', '10.66.0.11', 'www.example.com', 1, 1)"
    )
    for label, host, port, domain, retired in (
        ("live", "a.example.com", 443, "www.example.com", None),
        ("other port", "a.example.com", 8443, "www.example.com", None),
        ("old 1", "b.example.com", 443, "www.example.com", 5),  # retired rows may repeat
        ("old 2", "b.example.com", 443, "www.example.com", 6),
        ("b live", "b.example.com", 443, "www.example.com", None),
    ):
        conn.execute(_INSERT, (label, host, port, domain, retired))
    conn.commit()
    conn.close()
    assert migrate.current_revision(path) == "0005"
    return path


def _index_names(conn: sqlite3.Connection) -> set[str]:
    return {r[1] for r in conn.execute("PRAGMA index_list(entry_points)")}


def test_0005_is_the_parent_of_0006() -> None:
    path = migrate.MIGRATIONS_DIR / "versions" / "0006_entry_point_host_port_tls.py"
    spec = importlib.util.spec_from_file_location("migration_0006", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (module.revision, module.down_revision) == ("0006", "0005")
    with pytest.raises(NotImplementedError):
        module.downgrade()


def test_the_migration_swaps_the_index_and_keeps_every_row(tmp_path: Path) -> None:
    path = _database_at_0005(tmp_path)
    conn = sqlite3.connect(path)
    assert "ux_entry_host_port" in _index_names(conn)
    before = conn.execute("SELECT * FROM entry_points ORDER BY id").fetchall()
    conn.close()

    migrate.upgrade(path)
    assert migrate.current_revision(path) == migrate.head_revision()
    migrate.assert_schema_at_head(path)

    conn = sqlite3.connect(path)
    try:
        names = _index_names(conn)
        assert "ux_entry_host_port" not in names
        assert "ux_entry_host_port_tls" in names
        (sql,) = conn.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'ux_entry_host_port_tls'"
        ).fetchone()
        assert "lower(tls_domain)" in sql
        assert "retired_at IS NULL" in sql
        assert conn.execute("SELECT * FROM entry_points ORDER BY id").fetchall() == before
    finally:
        conn.close()


def test_after_the_migration_one_front_serves_two_names(tmp_path: Path) -> None:
    path = _database_at_0005(tmp_path)
    migrate.upgrade(path)
    conn = sqlite3.connect(path)
    try:
        # the old rule refused this; the new one accepts another FakeTLS name on a live address
        conn.execute(_INSERT, ("second name", "a.example.com", 443, "other.example.com", None))
        for domain in ("www.example.com", "WWW.EXAMPLE.COM"):  # the same triple, any case
            with pytest.raises(sqlite3.IntegrityError, match="UNIQUE constraint failed"):
                conn.execute(_INSERT, ("dup", "a.example.com", 443, domain, None))
        # a retired row never collides
        conn.execute(_INSERT, ("gone", "a.example.com", 443, "www.example.com", 9))
        assert conn.execute(
            "SELECT count(*) FROM entry_points WHERE host = 'a.example.com' AND port = 443"
            " AND retired_at IS NULL"
        ).fetchone() == (2,)
    finally:
        conn.close()
