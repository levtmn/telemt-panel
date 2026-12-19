"""Alembic helpers: run migrations, read the current revision, compare it with head.

Migrations are forward-only (design section 2): there is no downgrade. Recovery from a bad
upgrade is the pre-upgrade snapshot (``mtpanel db upgrade`` takes one first), never a
downgrade script.

The migration scripts live in ``<repo>/migrations`` next to ``alembic.ini``; deployments are
repository checkouts (``/opt/mtpanel/releases/<sha>``), so the location is derived from this
file. The database path is handed to ``migrations/env.py`` through ``Config.attributes``.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Final

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from mtpanel.db.engine import PathLike

REPO_ROOT: Final = Path(__file__).resolve().parents[3]
MIGRATIONS_DIR: Final = REPO_ROOT / "migrations"
ALEMBIC_INI: Final = REPO_ROOT / "alembic.ini"

DB_PATH_ATTRIBUTE: Final = "db_path"


class SchemaVersionError(RuntimeError):
    """The database schema revision differs from the head of this code."""

    def __init__(self, current: str | None, head: str) -> None:
        self.current = current
        self.head = head
        shown = current if current is not None else "none"
        super().__init__(
            f"database schema revision is {shown}, this version of the panel needs {head}; "
            "run 'mtpanel db upgrade' (or restore the matching code version)"
        )


def alembic_config(db_path: PathLike | None = None) -> Config:
    """Alembic ``Config`` for the repository; ``db_path`` goes to ``env.py`` if given."""
    cfg = Config(str(ALEMBIC_INI)) if ALEMBIC_INI.is_file() else Config()
    # configparser interpolation treats '%' specially; escape it.
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR).replace("%", "%%"))
    if db_path is not None:
        cfg.attributes[DB_PATH_ATTRIBUTE] = str(db_path)
    return cfg


def head_revision() -> str:
    """The single head revision of the migration scripts."""
    head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    if head is None:
        raise RuntimeError("no migrations found")
    return head


def current_revision(db_path: PathLike) -> str | None:
    """The revision recorded in ``alembic_version`` (``None`` if the table is missing/empty).

    Opens the file read-write-capable but only runs a ``SELECT``: it takes no write lock.
    Raises ``FileNotFoundError`` for a missing file instead of creating an empty database.
    """
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {path}")
    conn = sqlite3.connect(path, isolation_level=None, timeout=5.0)
    try:
        try:
            row = conn.execute("SELECT version_num FROM alembic_version").fetchone()
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc):
                return None
            raise
    finally:
        conn.close()
    return None if row is None else str(row[0])


def pending_migrations(db_path: PathLike) -> bool:
    """True if the database is behind the head revision."""
    return current_revision(db_path) != head_revision()


def assert_schema_at_head(db_path: PathLike) -> None:
    """Raise :class:`SchemaVersionError` unless the DB is exactly at the code's head.

    Every process calls this at start-up (design 13.3): a process must never run against a
    schema it does not understand, newer or older.
    """
    current = current_revision(db_path)
    head = head_revision()
    if current != head:
        raise SchemaVersionError(current, head)


def upgrade(db_path: PathLike, revision: str = "head") -> None:
    """Run Alembic ``upgrade`` on an *existing* database file.

    New databases are created by :func:`mtpanel.db.engine.init_db`, which sets
    ``auto_vacuum`` first; refusing a missing file here keeps an accidental ``upgrade`` from
    creating a database without it.
    """
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {path} (create it with init_db)")
    command.upgrade(alembic_config(path), revision)
