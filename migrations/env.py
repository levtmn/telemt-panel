"""Alembic environment for the panel database.

* Online mode only: SQLite DDL is rendered and run through a synchronous engine from
  ``mtpanel.db.engine.sync_engine``. ``--sql`` (offline) output is not supported.
* ``render_as_batch=True``: ``ALTER`` operations on SQLite become batch (copy-and-rename)
  operations, which needs every constraint to be named (see ``mtpanel.db.base``).
* Foreign keys are switched *off* for the migration connection (the pragma cannot change
  inside a transaction and batch mode drops and renames tables) and
  ``PRAGMA foreign_key_check`` must come back empty afterwards, otherwise the migration is
  reported as failed.
* The database path comes from ``Config.attributes["db_path"]``, ``-x db_path=...`` or the
  panel settings, in that order (see ``alembic.ini``). A missing database is created only with
  ``-x create=1``, through ``create_empty_database`` (which sets ``auto_vacuum=INCREMENTAL``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from alembic import context
from sqlalchemy import Connection

import mtpanel.db.models  # noqa: F401  (registers every table on Base.metadata)
from mtpanel.db.base import Base
from mtpanel.db.engine import create_empty_database, sync_engine

config = context.config
target_metadata = Base.metadata


def _resolve_db_path() -> Path:
    attribute = config.attributes.get("db_path")
    if attribute:
        return Path(str(attribute))
    from_x = context.get_x_argument(as_dictionary=True).get("db_path")
    if from_x:
        return Path(from_x)
    from mtpanel.config import load_settings

    return Path(load_settings().paths.db_path)


def include_object(
    obj: Any, name: str | None, type_: str, reflected: bool, compare_to: Any
) -> bool:
    """Alembic's own bookkeeping table is never part of the model comparison."""
    return not (type_ == "table" and name == "alembic_version")


def _run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        render_as_batch=True,
        compare_type=True,
        compare_server_default=True,
        include_object=include_object,
    )
    with context.begin_transaction():
        context.run_migrations()
    violations = connection.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
    connection.rollback()  # ends the read transaction opened by the check
    if violations:
        raise RuntimeError(f"foreign_key_check failed after migration: {violations[:10]!r}")


def run_migrations_online() -> None:
    supplied = config.attributes.get("connection")
    if supplied is not None:
        _run(supplied)
        return
    db_path = _resolve_db_path()
    if not db_path.exists() or db_path.stat().st_size == 0:
        # A missing file is never created implicitly (not even by `alembic current`):
        # auto_vacuum=INCREMENTAL must be chosen before the first table exists.
        if context.get_x_argument(as_dictionary=True).get("create") != "1":
            raise RuntimeError(
                f"database {db_path} does not exist; create it with 'mtpanel db upgrade' "
                "or pass -x create=1 (scratch databases only)"
            )
        db_path.parent.mkdir(parents=True, exist_ok=True)
        create_empty_database(db_path)
    engine = sync_engine(db_path, foreign_keys=False)
    try:
        with engine.connect() as connection:
            _run(connection)
    finally:
        engine.dispose()


if context.is_offline_mode():
    raise RuntimeError("offline (--sql) migrations are not supported for the SQLite panel database")

run_migrations_online()
