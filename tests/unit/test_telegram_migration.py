"""Migration 0004: the Telegram link of a user (``users.telegram_*``, ``telegram_link_codes``)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from mtpanel.db import migrate
from mtpanel.db.engine import create_empty_database


def _old_database(tmp_path: Path) -> Path:
    path = tmp_path / "old.db"
    create_empty_database(path)
    migrate.upgrade(path, "0003")
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO plans(code, name, kind, created_at, updated_at)"
        " VALUES ('p', 'P', 'paid', 1, 1)"
    )
    for name, status in (("ivan", "active"), ("olga", "disabled"), ("gone", "deleted")):
        conn.execute(
            "INSERT INTO users(username, display_name, status, plan_id, secret, email, created_at,"
            " updated_at) VALUES (?, ?, ?, 1, ?, ?, 1, 1)",
            (
                name,
                name.title(),
                status,
                "00112233445566778899aabbccddee0" + name[0],
                f"{name}@x.org",
            ),
        )
    conn.commit()
    conn.close()
    assert migrate.current_revision(path) == "0003"
    return path


def test_upgrade_keeps_rows_and_adds_nullable_columns(tmp_path: Path) -> None:
    path = _old_database(tmp_path)
    migrate.upgrade(path)
    assert migrate.current_revision(path) == migrate.head_revision()
    migrate.assert_schema_at_head(path)
    conn = sqlite3.connect(path)
    try:
        columns = {r[1]: (r[2], r[3], r[4]) for r in conn.execute("PRAGMA table_info(users)")}
        for name, kind in (
            ("telegram_user_id", "INTEGER"),
            ("telegram_linked_at", "INTEGER"),
            ("telegram_seen_at", "INTEGER"),
            ("telegram_state", "TEXT"),
        ):
            assert columns[name] == (kind, 0, None)  # nullable, no default: old rows are NULL
        rows = conn.execute(
            "SELECT username, email, telegram_user_id, telegram_linked_at, telegram_seen_at,"
            " telegram_state FROM users ORDER BY id"
        ).fetchall()
        assert rows == [
            ("ivan", "ivan@x.org", None, None, None, None),
            ("olga", "olga@x.org", None, None, None, None),
            ("gone", "gone@x.org", None, None, None, None),
        ]
        cols = [r[1] for r in conn.execute("PRAGMA table_info(telegram_link_codes)")]
        assert cols == [
            "id",
            "telegram_user_id",
            "user_id",
            "code_hash",
            "created_at",
            "expires_at",
            "attempts",
            "used_at",
        ]
    finally:
        conn.close()


def test_the_partial_unique_index_and_the_code_table_constraints(tmp_path: Path) -> None:
    path = _old_database(tmp_path)
    migrate.upgrade(path)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.execute("UPDATE users SET telegram_user_id = 555 WHERE username = 'ivan'")
        conn.execute("UPDATE users SET telegram_user_id = 555 WHERE username = 'gone'")  # deleted
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            conn.execute("UPDATE users SET telegram_user_id = 555 WHERE username = 'olga'")
        conn.execute("UPDATE users SET telegram_user_id = 556 WHERE username = 'olga'")  # disabled
        conn.execute("UPDATE users SET telegram_user_id = NULL")  # NULLs never collide
        conn.execute("UPDATE users SET telegram_user_id = NULL WHERE username = 'ivan'")
        conn.execute(
            "INSERT INTO telegram_link_codes(telegram_user_id, user_id, code_hash, created_at,"
            " expires_at) VALUES (1, NULL, '', 1, 1)"
        )
        row = conn.execute("SELECT attempts, used_at FROM telegram_link_codes").fetchone()
        assert row == (0, None)
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            conn.execute(
                "INSERT INTO telegram_link_codes(telegram_user_id, user_id, code_hash, created_at,"
                " expires_at) VALUES (1, 999, 'h', 1, 1)"
            )
    finally:
        conn.close()
