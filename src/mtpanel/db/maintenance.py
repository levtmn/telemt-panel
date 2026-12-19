"""Offline database checks and snapshots (``VACUUM INTO``, ``integrity_check``).

These use a plain ``sqlite3`` connection in autocommit mode on purpose: ``VACUUM`` cannot run
inside a transaction, and the engine layer opens every transaction with ``BEGIN IMMEDIATE``.
All functions are synchronous; async code runs them with ``asyncio.to_thread``.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Final

from mtpanel.db.engine import BUSY_TIMEOUT_MS, PathLike

#: Mode of snapshot files and of the directory that holds them (they contain every secret).
SNAPSHOT_FILE_MODE: Final = 0o600
SNAPSHOT_DIR_MODE: Final = 0o700


def _connect(db_path: PathLike) -> sqlite3.Connection:
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {path}")
    conn = sqlite3.connect(path, isolation_level=None, timeout=BUSY_TIMEOUT_MS / 1000)
    conn.execute("PRAGMA trusted_schema = OFF")
    return conn


def integrity_check(db_path: PathLike) -> list[str]:
    """Result of ``PRAGMA integrity_check`` without the final ``ok``: ``[]`` means healthy."""
    with closing(_connect(db_path)) as conn:
        rows = [str(row[0]) for row in conn.execute("PRAGMA integrity_check")]
    return [] if rows == ["ok"] else rows


def foreign_key_check(db_path: PathLike) -> list[tuple[str, int | None, str, int]]:
    """Violations from ``PRAGMA foreign_key_check`` as ``(table, rowid, parent, fk_index)``."""
    with closing(_connect(db_path)) as conn:
        return [
            (str(table), rowid, str(parent), int(fkid))
            for table, rowid, parent, fkid in conn.execute("PRAGMA foreign_key_check")
        ]


def vacuum_into(db_path: PathLike, dest: PathLike) -> Path:
    """Write a consistent, defragmented copy of the live database to ``dest``.

    ``dest`` must not exist. It is created with mode ``0600`` (a snapshot holds every user
    secret) and its parent directory with ``0700`` if missing. A failed snapshot leaves no
    partial file behind.
    """
    target = Path(dest)
    if target.exists():
        raise FileExistsError(f"snapshot target already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True, mode=SNAPSHOT_DIR_MODE)
    # VACUUM INTO accepts an existing *empty* file, so pre-creating it fixes the mode.
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, SNAPSHOT_FILE_MODE)
    os.close(fd)
    try:
        with closing(_connect(db_path)) as conn:
            conn.execute("VACUUM INTO ?", (os.fspath(target),))
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    return target
