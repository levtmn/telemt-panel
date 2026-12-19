"""``mtpanel db``: migrations and health checks for the panel database.

* ``upgrade``: create the database if it does not exist, otherwise take a pre-upgrade
  snapshot (``VACUUM INTO`` into the backups directory) and run Alembic to head.
* ``current``: print the schema revision.
* ``check``: ``PRAGMA integrity_check`` plus ``PRAGMA foreign_key_check``.

The database path comes from the panel settings (``Settings.paths.db_path``); ``--db`` (and
``--backups-dir``) override it, mainly for tests and for operating on a copy.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from alembic.util.exc import CommandError
from sqlalchemy.exc import SQLAlchemyError

from mtpanel.db import maintenance, migrate
from mtpanel.db.engine import init_db

COMMAND_NAME = "db"

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Database migrations and checks")

DbOption = Annotated[
    Path | None,
    typer.Option("--db", help="Database file (default: paths.db_path from the panel settings)."),
]
BackupsDirOption = Annotated[
    Path | None,
    typer.Option(
        "--backups-dir",
        help="Directory for the pre-upgrade snapshot "
        "(default: paths.backups_dir, or <db dir>/backups with --db).",
    ),
]


def _resolve_paths(db: Path | None, backups_dir: Path | None) -> tuple[Path, Path]:
    """Database path and snapshot directory; settings are loaded only when needed."""
    if db is not None:
        return db, backups_dir if backups_dir is not None else db.parent / "backups"
    from mtpanel.config import load_settings

    settings = load_settings()
    return settings.paths.db_path, (
        backups_dir if backups_dir is not None else settings.paths.backups_dir
    )


def _fail(message: str, code: int = 1) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(code)


# Everything a failing open/snapshot/migration can raise; reported as one line, exit code 1.
_DB_ERRORS = (OSError, sqlite3.Error, SQLAlchemyError, CommandError, RuntimeError)


@app.command()
def upgrade(db: DbOption = None, backups_dir: BackupsDirOption = None) -> None:
    """Create the database or migrate it to the latest revision (snapshot first).

    The snapshot is a plain (unencrypted) copy made with ``VACUUM INTO`` with mode 0600 in a
    0700 directory; it contains every user secret, so treat it like the database itself. If
    the migration fails the snapshot is kept and its path is printed: recovery is to copy it
    back over the database (there is no downgrade).
    """
    db_path, snapshots = _resolve_paths(db, backups_dir)
    snapshot: Path | None = None
    try:
        if not db_path.exists() or db_path.stat().st_size == 0:
            init_db(db_path)
            typer.echo(f"created {db_path} at revision {migrate.current_revision(db_path)}")
            return
        current = migrate.current_revision(db_path)
        head = migrate.head_revision()
        if current == head:
            typer.echo(f"already at revision {head}; nothing to do")
            return
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        snapshot = maintenance.vacuum_into(
            db_path, snapshots / f"pre-upgrade-{current or 'none'}-{stamp}.db"
        )
        typer.echo(f"snapshot written to {snapshot}")
        migrate.upgrade(db_path)
    except _DB_ERRORS as exc:
        message = f"upgrade failed: {exc}"
        if snapshot is not None:
            message += f"\npre-upgrade snapshot kept at {snapshot}"
        raise _fail(message) from exc
    typer.echo(f"upgraded {current or 'none'} -> {migrate.current_revision(db_path)}")


@app.command()
def current(db: DbOption = None) -> None:
    """Print the current schema revision (and whether it is the latest)."""
    db_path, _ = _resolve_paths(db, None)
    try:
        revision = migrate.current_revision(db_path)
    except _DB_ERRORS as exc:
        raise _fail(f"cannot read {db_path}: {exc}") from exc
    head = migrate.head_revision()
    if revision is None:
        typer.echo(f"none (head is {head})")
    elif revision == head:
        typer.echo(f"{revision} (head)")
    else:
        typer.echo(f"{revision} (head is {head})")


@app.command()
def check(db: DbOption = None) -> None:
    """Run integrity_check and foreign_key_check; exit 1 on any problem."""
    db_path, _ = _resolve_paths(db, None)
    try:
        problems = maintenance.integrity_check(db_path)
        violations = maintenance.foreign_key_check(db_path)
    except _DB_ERRORS as exc:
        raise _fail(f"check failed: {exc}") from exc
    for line in problems:
        typer.echo(f"integrity_check: {line}", err=True)
    for table, rowid, parent, _fkid in violations:
        typer.echo(
            f"foreign_key_check: {table} rowid={rowid} -> missing parent in {parent}", err=True
        )
    if problems or violations:
        raise typer.Exit(1)
    typer.echo("ok")
