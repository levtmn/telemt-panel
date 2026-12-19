"""SQLite engines, sessions and the write-transaction discipline (design sections 1.3 and 2).

How transactions work here
--------------------------
The panel has two writer processes (web and worker) plus short-lived CLI runs on one SQLite
file in WAL mode. WAL lets readers run while a writer is active, but two writers still
serialize on a single write lock, and a *deferred* ``BEGIN`` that later upgrades from read to
write fails at once with ``SQLITE_BUSY`` (without consulting ``busy_timeout``) if somebody
committed in between. The classic symptom is "database is locked" under light load. The fix
is to take the write lock up front:

* Connections are opened with ``isolation_level=None``. That switches the ``sqlite3`` module
  to autocommit mode, so the driver never emits its own ``BEGIN``/``COMMIT`` behind
  SQLAlchemy's back (this also makes ``SAVEPOINT`` and DDL behave transactionally).
* A SQLAlchemy ``begin`` event handler then issues the ``BEGIN`` itself. The statement is
  chosen from the connection's execution option ``mtpanel_tx_mode``:

  - ``"write"`` (the default, and what :func:`write_tx` requests) is ``BEGIN IMMEDIATE``. The
    write lock is acquired when the transaction starts and, if another writer holds it, the
    call waits up to ``busy_timeout`` (5 s) instead of failing later. Writers therefore queue
    and every read-modify-write inside :func:`write_tx` is atomic.
  - ``"read"`` (what :func:`read_session` requests) is a plain deferred ``BEGIN`` and the
    connection is switched to ``PRAGMA query_only=ON``, so a reader never takes the write lock
    and an accidental write fails loudly instead of silently upgrading the transaction.
  - ``"none"`` (what :func:`autocommit_connection` requests) emits no ``BEGIN`` at all: every
    statement autocommits. It exists for the few statements SQLite refuses inside a
    transaction (``PRAGMA wal_checkpoint``, ``incremental_vacuum``, ``VACUUM``).

  A session that is used without any helper gets the write behaviour: failing safe means
  paying the lock, never hitting a mid-transaction ``SQLITE_BUSY``.
* The write lock is held until commit, so **no network or SSH ``await`` may happen inside
  :func:`write_tx`** (design 1.3). :func:`write_tx` records itself in a context variable and
  :func:`assert_not_in_write_tx` raises ``RuntimeError`` when network code runs inside it.

Every connection (async, sync, Alembic) gets the PRAGMAs of design section 2.
"""

from __future__ import annotations

import contextvars
import os
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Final

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import URL, Connection
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

#: Minimum SQLite: ``RETURNING`` (3.35) for server-default fetching, ``VACUUM INTO`` (3.27).
MIN_SQLITE_VERSION: Final = (3, 35, 0)

#: Connection execution option that selects the ``BEGIN`` flavour; see the module docstring.
TX_MODE_OPTION: Final = "mtpanel_tx_mode"
TX_WRITE: Final = "write"
TX_READ: Final = "read"
TX_NONE: Final = "none"

#: ``busy_timeout`` in milliseconds: how long a writer waits for the write lock.
BUSY_TIMEOUT_MS: Final = 5000

#: ``journal_size_limit`` in bytes (64 MiB): the WAL file shrinks back after a checkpoint.
JOURNAL_SIZE_LIMIT: Final = 67_108_864

#: Mode of a freshly created database file (design 4.2: "DB file 0640").
DB_FILE_MODE: Final = 0o640

#: ``PRAGMA auto_vacuum`` value of ``INCREMENTAL``.
AUTO_VACUUM_INCREMENTAL: Final = 2

PathLike = str | os.PathLike[str]


def _check_sqlite_version() -> None:
    if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:
        needed = ".".join(map(str, MIN_SQLITE_VERSION))
        raise RuntimeError(f"SQLite >= {needed} is required, found {sqlite3.sqlite_version}")


def _require_initialized(db_path: PathLike) -> None:
    """Refuse to open a database file that does not exist yet (or is empty).

    SQLite creates a missing file on first use, and the per-connection ``PRAGMA journal_mode =
    WAL`` makes that file non-empty at once. Such an accidental database has the default
    ``auto_vacuum=NONE`` (it can never become ``INCREMENTAL`` without a full ``VACUUM``), is
    created with the process umask (typically world-readable, while it will hold every user
    secret; design 4.2 says ``0640``) and is then refused by :func:`init_db` as "already
    existing". A service started with a wrong path or before ``mtpanel db upgrade`` therefore
    has to fail loudly here instead of quietly poisoning the real database path.
    """
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(
            f"database not found: {path} (create it with 'mtpanel db upgrade' first)"
        )
    if path.stat().st_size == 0:
        raise RuntimeError(
            f"database {path} is empty and was never initialized "
            "(create it with 'mtpanel db upgrade' first)"
        )


def connection_pragmas(*, foreign_keys: bool = True) -> tuple[str, ...]:
    """PRAGMAs applied to every new connection (design section 2).

    ``busy_timeout`` comes first so that the following statements (notably the switch to WAL,
    which needs a lock) already wait instead of failing.
    """
    return (
        f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}",
        "PRAGMA journal_mode = WAL",
        "PRAGMA synchronous = NORMAL",
        f"PRAGMA foreign_keys = {'ON' if foreign_keys else 'OFF'}",
        "PRAGMA trusted_schema = OFF",
        f"PRAGMA journal_size_limit = {JOURNAL_SIZE_LIMIT}",
    )


def _install_listeners(engine: Engine, *, foreign_keys: bool) -> None:
    pragmas = connection_pragmas(foreign_keys=foreign_keys)

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            for pragma in pragmas:
                cursor.execute(pragma)
                if pragma == "PRAGMA journal_mode = WAL":
                    row = cursor.fetchone()
                    if row is None or str(row[0]).lower() != "wal":
                        raise RuntimeError(f"cannot enable WAL journal mode (got {row!r})")
        finally:
            cursor.close()

    @event.listens_for(engine, "begin")
    def _on_begin(conn: Connection) -> None:
        mode = conn.get_execution_options().get(TX_MODE_OPTION)
        if mode == TX_READ:
            conn.exec_driver_sql("BEGIN")
            conn.exec_driver_sql("PRAGMA query_only = ON")
            return
        # A pooled connection may still be query_only from an earlier read session.
        conn.exec_driver_sql("PRAGMA query_only = OFF")
        if mode != TX_NONE:
            conn.exec_driver_sql("BEGIN IMMEDIATE")


def _sqlite_url(drivername: str, db_path: PathLike) -> URL:
    return URL.create(drivername, database=os.fspath(db_path))


def make_engine(db_path: PathLike, *, echo: bool = False) -> AsyncEngine:
    """Create the async engine (``sqlite+aiosqlite``) for the panel database file.

    Only file-backed databases are supported (WAL needs a real file); the file must already
    exist and be migrated (:func:`init_db`). A missing or empty file raises
    ``FileNotFoundError`` / ``RuntimeError`` instead of being created implicitly (see
    :func:`_require_initialized`).
    """
    _check_sqlite_version()
    _require_initialized(db_path)
    engine = create_async_engine(
        _sqlite_url("sqlite+aiosqlite", db_path),
        echo=echo,
        # Statement parameters carry user secrets; keep them out of every exception text and log.
        hide_parameters=True,
        connect_args={"isolation_level": None},
    )
    _install_listeners(engine.sync_engine, foreign_keys=True)
    return engine


def make_sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Session factory; ``expire_on_commit=False`` so objects stay usable after a commit."""
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


def sync_engine(db_path: PathLike, *, foreign_keys: bool = True) -> Engine:
    """Synchronous engine for Alembic, the CLI and backup code.

    It does not pool (``NullPool``), so a closed connection is really closed and the WAL can
    be checkpointed. ``foreign_keys=False`` is for migrations only: SQLite batch mode rebuilds
    tables by copy-and-rename and the pragma cannot be changed inside a transaction, so the
    migration runner switches it off for the whole connection and verifies
    ``PRAGMA foreign_key_check`` afterwards. Like :func:`make_engine` it never creates the file.
    """
    _check_sqlite_version()
    _require_initialized(db_path)
    engine = create_engine(
        _sqlite_url("sqlite", db_path),
        poolclass=NullPool,
        hide_parameters=True,
        connect_args={"isolation_level": None},
    )
    _install_listeners(engine, foreign_keys=foreign_keys)
    return engine


class _WriteTxState:
    """Marks one live :func:`write_tx`; cleared on exit so stale task copies stop matching."""

    __slots__ = ("active",)

    def __init__(self) -> None:
        self.active = True


_current_write_tx: contextvars.ContextVar[_WriteTxState | None] = contextvars.ContextVar(
    "mtpanel_write_tx", default=None
)


def in_write_tx() -> bool:
    """True while the current task (or one spawned from it) is inside :func:`write_tx`."""
    state = _current_write_tx.get()
    return state is not None and state.active


def assert_not_in_write_tx(what: str = "network I/O") -> None:
    """Raise ``RuntimeError`` if called inside :func:`write_tx`.

    Network and SSH code calls this before it awaits anything slow: the write lock would be
    held for the whole round trip and stall every other writer (design 1.3).
    """
    if in_write_tx():
        raise RuntimeError(f"{what} is forbidden inside write_tx(): the DB write lock is held")


@asynccontextmanager
async def write_tx(sm: async_sessionmaker[AsyncSession]) -> AsyncIterator[AsyncSession]:
    """Yield a session inside ``BEGIN IMMEDIATE``; commit on success, roll back on error.

    The write lock is taken when the block is entered, waiting up to ``busy_timeout`` for
    other writers. Not re-entrant: opening a second :func:`write_tx` from inside one would wait
    for the lock its own task holds, so it raises ``RuntimeError`` immediately. Use the yielded
    session for everything; do not ``await`` network calls inside the block.
    """
    if in_write_tx():
        raise RuntimeError("write_tx() is not re-entrant; pass the session down instead")
    async with sm() as session:
        await session.connection(execution_options={TX_MODE_OPTION: TX_WRITE})
        state = _WriteTxState()
        token = _current_write_tx.set(state)
        try:
            yield session
            await session.commit()
        except BaseException:
            await session.rollback()
            raise
        finally:
            state.active = False
            try:
                _current_write_tx.reset(token)
            except ValueError:  # exited from a different context than it was entered in
                _current_write_tx.set(None)


@asynccontextmanager
async def read_session(sm: async_sessionmaker[AsyncSession]) -> AsyncIterator[AsyncSession]:
    """Yield a read-only session: deferred ``BEGIN``, no write lock, ``query_only=ON``.

    Readers see one consistent WAL snapshot for the whole block and never block (or are
    blocked by) a writer. The transaction is rolled back when the block ends, and instances
    loaded inside stay readable afterwards (detached, not expired). Writing through this
    session raises ``sqlite3.OperationalError`` ("attempt to write a readonly database").
    """
    async with sm() as session:
        await session.connection(execution_options={TX_MODE_OPTION: TX_READ})
        yield session
        # No explicit rollback: closing the session at the end of the ``async with`` rolls the
        # read transaction back and detaches the instances *without* expiring them, so objects
        # loaded here stay readable after the block (a ``rollback()`` would expire them).


@asynccontextmanager
async def autocommit_connection(engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    """Yield a connection with no open transaction: each statement autocommits.

    For housekeeping SQLite refuses inside a transaction, notably ``PRAGMA
    wal_checkpoint(TRUNCATE)`` and ``PRAGMA incremental_vacuum`` (design 1.3, ``daily`` loop).
    Do not use it for ordinary data changes: there is no atomicity across statements. Like
    :func:`write_tx` it must not be held across network calls.
    """
    async with engine.connect() as conn:
        await conn.execution_options(**{TX_MODE_OPTION: TX_NONE})
        yield conn


async def wal_checkpoint(engine: AsyncEngine, mode: str = "TRUNCATE") -> tuple[int, int, int]:
    """Run ``PRAGMA wal_checkpoint(mode)``; returns ``(busy, wal_pages, checkpointed_pages)``.

    ``busy`` is 1 when a reader or writer prevented a full checkpoint (the caller may retry
    later). ``mode`` is one of ``PASSIVE``, ``FULL``, ``RESTART``, ``TRUNCATE``.
    """
    if mode not in {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}:
        raise ValueError(f"invalid wal_checkpoint mode: {mode!r}")
    async with autocommit_connection(engine) as conn:
        row = (await conn.exec_driver_sql(f"PRAGMA wal_checkpoint({mode})")).one()
    busy, log, done = tuple(row)
    return int(busy), int(log), int(done)


async def incremental_vacuum(engine: AsyncEngine, pages: int | None = None) -> int:
    """Return free pages to the filesystem (``auto_vacuum=INCREMENTAL``); returns pages freed.

    ``PRAGMA incremental_vacuum`` releases one page per *step* of the statement, so merely
    executing it frees a single page; this helper steps it to completion through the driver
    connection. ``pages`` bounds the work (``None`` frees every free page).
    """
    if pages is not None and pages < 1:
        raise ValueError("pages must be positive")
    sql = "PRAGMA incremental_vacuum" if pages is None else f"PRAGMA incremental_vacuum({pages})"
    async with autocommit_connection(engine) as conn:
        before = (await conn.exec_driver_sql("PRAGMA freelist_count")).scalar_one()
        raw = await conn.get_raw_connection()
        cursor = await raw.driver_connection.execute(sql)  # type: ignore[union-attr]
        await cursor.fetchall()
        await cursor.close()
        after = (await conn.exec_driver_sql("PRAGMA freelist_count")).scalar_one()
    return int(before - after)


def create_empty_database(path: Path) -> None:
    """Create ``path`` as an empty WAL database with ``auto_vacuum=INCREMENTAL``.

    ``auto_vacuum`` can only be chosen before the first table exists; afterwards changing it
    needs a full ``VACUUM``. Setting it on the brand-new file persists it in the header. The
    file must not exist or must be empty (callers check); its parent directory must exist.
    Both :func:`init_db` and ``migrations/env.py`` (for ``alembic upgrade`` on a missing
    file) use this, so no path can create a database without ``auto_vacuum``.
    """
    # Pre-create the file so its mode is DB_FILE_MODE; SQLite gives -wal/-shm the same mode.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, DB_FILE_MODE)
    os.close(fd)
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        conn.execute("PRAGMA auto_vacuum = INCREMENTAL")
        conn.execute("PRAGMA journal_mode = WAL")
    finally:
        conn.close()


def init_db(db_path: PathLike) -> None:
    """Create a NEW database and migrate it to head.

    ``auto_vacuum=INCREMENTAL`` is set before any table exists (see
    :func:`create_empty_database`), then Alembic runs ``upgrade head``. Raises
    ``FileExistsError`` if ``db_path`` already holds data: existing databases are upgraded
    with ``mtpanel db upgrade`` (which takes a snapshot first), never re-initialized.
    """
    from mtpanel.db.migrate import upgrade  # local import: keeps alembic out of web startup

    _check_sqlite_version()
    path = Path(db_path)
    if path.exists() and path.stat().st_size > 0:
        raise FileExistsError(f"{path} already exists; use 'mtpanel db upgrade' to migrate it")
    path.parent.mkdir(parents=True, exist_ok=True)
    create_empty_database(path)
    upgrade(path)
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        auto_vacuum = conn.execute("PRAGMA auto_vacuum").fetchone()[0]
    finally:
        conn.close()
    if auto_vacuum != AUTO_VACUUM_INCREMENTAL:
        raise RuntimeError(f"new database has auto_vacuum={auto_vacuum}, expected 2 (INCREMENTAL)")
