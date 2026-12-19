"""Engine, PRAGMAs, init_db and the write-transaction discipline (design 1.3 and 2)."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event, select, text
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.db import migrate
from mtpanel.db.engine import (
    TX_MODE_OPTION,
    TX_READ,
    assert_not_in_write_tx,
    autocommit_connection,
    in_write_tx,
    incremental_vacuum,
    init_db,
    make_engine,
    make_sessionmaker,
    read_session,
    sync_engine,
    wal_checkpoint,
    write_tx,
)
from mtpanel.db.models import Notification, Setting, User

SessionMaker = async_sessionmaker[AsyncSession]


def _pragma(conn: Any, name: str) -> Any:
    return conn.execute(text(f"PRAGMA {name}")).scalar_one()


def _writer_lock_is_free(path: Path) -> bool:
    """Can another process start a write transaction right now (no waiting)?"""
    conn = sqlite3.connect(path, isolation_level=None, timeout=0)
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError:  # "database is locked": someone holds the write lock
        return False
    else:
        conn.execute("ROLLBACK")
        return True
    finally:
        conn.close()


def _size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


def _wal_of(db: Path) -> Path:
    return db.with_name(db.name + "-wal")


def _record_begins(engine: AsyncEngine) -> list[str]:
    statements: list[str] = []

    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def _capture(conn: Any, cursor: Any, statement: str, *rest: Any) -> None:
        if statement.startswith("BEGIN"):
            statements.append(statement)

    return statements


# --- PRAGMAs ------------------------------------------------------------------------------


EXPECTED_PRAGMAS = {
    "journal_mode": "wal",
    "synchronous": 1,  # NORMAL
    "busy_timeout": 5000,
    "foreign_keys": 1,
    "trusted_schema": 0,
    "journal_size_limit": 67108864,
}


async def test_pragmas_on_every_async_connection(engine: AsyncEngine) -> None:
    # Two simultaneously checked-out connections are two distinct physical connections. They
    # are read-mode: a default (write-mode) connection would hold the write lock and make the
    # second one wait, which is exactly the point of the design.
    first = await (await engine.connect()).execution_options(**{TX_MODE_OPTION: TX_READ})
    second = await (await engine.connect()).execution_options(**{TX_MODE_OPTION: TX_READ})
    try:
        assert first.sync_connection is not second.sync_connection
        for conn in (first, second):
            for name, expected in EXPECTED_PRAGMAS.items():
                value = (await conn.execute(text(f"PRAGMA {name}"))).scalar_one()
                assert value == expected, name
    finally:
        await first.close()
        await second.close()


def test_pragmas_on_sync_engine(migrated_db_path: Path) -> None:
    eng = sync_engine(migrated_db_path)
    try:
        with eng.connect() as conn:
            for name, expected in EXPECTED_PRAGMAS.items():
                assert _pragma(conn, name) == expected, name
    finally:
        eng.dispose()


def test_sync_engine_can_disable_foreign_keys_for_migrations(migrated_db_path: Path) -> None:
    eng = sync_engine(migrated_db_path, foreign_keys=False)
    try:
        with eng.connect() as conn:
            assert _pragma(conn, "foreign_keys") == 0
    finally:
        eng.dispose()


async def test_foreign_keys_are_enforced_through_the_orm_engine(engine: AsyncEngine) -> None:
    async with engine.connect() as conn:
        assert (await conn.execute(text("PRAGMA foreign_keys"))).scalar_one() == 1


# --- init_db ------------------------------------------------------------------------------


def test_init_db_sets_incremental_auto_vacuum_before_tables_exist(db_path: Path) -> None:
    init_db(db_path)
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert (
            conn.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0] > 30
        )
    finally:
        conn.close()


def test_init_db_runs_migrations_to_head(db_path: Path) -> None:
    init_db(db_path)
    assert migrate.current_revision(db_path) == migrate.head_revision()


def test_init_db_creates_parent_directories_and_a_private_file(tmp_path: Path) -> None:
    path = tmp_path / "state" / "nested" / "mtpanel.db"
    init_db(path)
    assert path.is_file()
    assert path.stat().st_mode & 0o777 == 0o640 & ~_umask()


def _umask() -> int:
    current = os.umask(0)
    os.umask(current)
    return current


def _modes(*paths: Path) -> dict[str, int]:
    return {path.name: path.stat().st_mode & 0o777 for path in paths if path.exists()}


async def test_wal_and_shm_sidecars_are_as_private_as_the_database(db_path: Path) -> None:
    """The WAL holds recent rows (user secrets) in the clear: it must not be world-readable."""
    init_db(db_path)  # not the copied fixture: its mode comes from shutil, not from init_db
    eng = make_engine(db_path)
    try:
        async with write_tx(make_sessionmaker(eng)) as s:
            s.add(Setting(key="a", value_json="1", updated_at=10))
        modes = _modes(
            db_path, db_path.with_name("mtpanel.db-wal"), db_path.with_name("mtpanel.db-shm")
        )
    finally:
        await eng.dispose()
    assert set(modes) == {"mtpanel.db", "mtpanel.db-wal", "mtpanel.db-shm"}
    assert set(modes.values()) == {0o640 & ~_umask()}


def test_init_db_refuses_an_existing_database(migrated_db_path: Path) -> None:
    before = migrated_db_path.read_bytes()
    with pytest.raises(FileExistsError):
        init_db(migrated_db_path)
    assert migrated_db_path.read_bytes() == before


def test_init_db_accepts_an_existing_empty_file(db_path: Path) -> None:
    db_path.touch()
    init_db(db_path)
    assert migrate.current_revision(db_path) == migrate.head_revision()
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
    finally:
        conn.close()


def test_a_new_database_passes_checks_and_leaves_no_wal_files(db_path: Path) -> None:
    init_db(db_path)
    assert sorted(p.name for p in db_path.parent.iterdir()) == [db_path.name]


# --- never create a database implicitly ---------------------------------------------------


def test_make_engine_refuses_a_missing_database_instead_of_creating_one(db_path: Path) -> None:
    """A service started before ``mtpanel db upgrade`` must fail, not leave a poisoned file.

    SQLite would create the file on first use: world-readable under the usual umask, WAL, and
    ``auto_vacuum=NONE`` for good (``init_db`` then refuses it as "already existing").
    """
    with pytest.raises(FileNotFoundError, match="mtpanel db upgrade"):
        make_engine(db_path)
    with pytest.raises(FileNotFoundError, match="mtpanel db upgrade"):
        sync_engine(db_path)
    assert not db_path.exists()
    assert list(db_path.parent.iterdir()) == []


def test_make_engine_refuses_a_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        make_engine(tmp_path / "nope" / "mtpanel.db")
    assert not (tmp_path / "nope").exists()


def test_engines_refuse_an_empty_file_without_touching_it(db_path: Path) -> None:
    db_path.touch()
    with pytest.raises(RuntimeError, match="empty"):
        make_engine(db_path)
    with pytest.raises(RuntimeError, match="empty"):
        sync_engine(db_path)
    assert db_path.stat().st_size == 0
    assert list(db_path.parent.iterdir()) == [db_path]


def test_a_refused_start_leaves_the_path_usable_for_init_db(db_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        make_engine(db_path)
    init_db(db_path)  # not "already exists": nothing was left behind
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
    finally:
        conn.close()
    assert db_path.stat().st_mode & 0o777 == 0o640 & ~_umask()
    assert migrate.current_revision(db_path) == migrate.head_revision()


async def test_the_guard_does_not_get_in_the_way_of_a_migrated_database(
    migrated_db_path: Path,
) -> None:
    eng = make_engine(migrated_db_path)
    try:
        async with make_sessionmaker(eng)() as s:
            assert (await s.execute(text("SELECT count(*) FROM plans"))).scalar_one() == 0
            await s.rollback()
    finally:
        await eng.dispose()


# --- write_tx / read_session --------------------------------------------------------------


async def test_write_tx_commits_on_success(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key="a", value_json="1", updated_at=10))
    async with read_session(sessionmaker) as s:
        assert (await s.get(Setting, "a")) is not None


async def test_write_tx_rolls_back_on_error(sessionmaker: SessionMaker) -> None:
    async def failing_transaction() -> None:
        async with write_tx(sessionmaker) as s:
            s.add(Setting(key="a", value_json="1", updated_at=10))
            await s.flush()
            raise ZeroDivisionError

    with pytest.raises(ZeroDivisionError):
        await failing_transaction()
    async with read_session(sessionmaker) as s:
        assert (await s.get(Setting, "a")) is None


async def test_write_tx_rolls_back_when_the_task_is_cancelled(
    sessionmaker: SessionMaker, migrated_db_path: Path
) -> None:
    inside = asyncio.Event()

    async def worker() -> None:
        async with write_tx(sessionmaker) as s:
            s.add(Setting(key="a", value_json="1", updated_at=10))
            await s.flush()
            inside.set()
            await asyncio.Event().wait()  # never finishes on its own

    task = asyncio.create_task(worker())
    await asyncio.wait_for(inside.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _writer_lock_is_free(migrated_db_path)
    async with read_session(sessionmaker) as s:
        assert (await s.get(Setting, "a")) is None


async def test_write_tx_takes_the_write_lock_up_front(
    sessionmaker: SessionMaker, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    begins = _record_begins(engine)
    assert _writer_lock_is_free(migrated_db_path)
    async with write_tx(sessionmaker) as s:
        # Nothing has been written yet, but the lock is already ours (BEGIN IMMEDIATE).
        assert not _writer_lock_is_free(migrated_db_path)
        await s.execute(select(Setting))
    assert _writer_lock_is_free(migrated_db_path)
    assert begins == ["BEGIN IMMEDIATE"]


async def test_read_session_uses_a_deferred_begin_and_never_takes_the_write_lock(
    sessionmaker: SessionMaker, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    begins = _record_begins(engine)
    async with read_session(sessionmaker) as s:
        await s.execute(select(Setting))
        assert _writer_lock_is_free(migrated_db_path)
    assert begins == ["BEGIN"]


async def test_read_session_rejects_writes(sessionmaker: SessionMaker) -> None:
    async with read_session(sessionmaker) as s:
        s.add(Setting(key="a", value_json="1", updated_at=10))
        with pytest.raises(OperationalError, match="readonly"):
            await s.flush()


async def test_a_pooled_connection_is_writable_again_after_a_read_session(
    sessionmaker: SessionMaker,
) -> None:
    async with read_session(sessionmaker) as s:
        await s.execute(select(Setting))
    # The (single) pooled connection was query_only during the read session.
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key="a", value_json="1", updated_at=10))
    async with read_session(sessionmaker) as s:
        assert (await s.get(Setting, "a")) is not None


async def test_a_plain_session_defaults_to_begin_immediate(
    sessionmaker: SessionMaker, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    """Failing safe: an un-wrapped session still takes the write lock at BEGIN."""
    begins = _record_begins(engine)
    async with sessionmaker() as s:
        await s.execute(select(Setting))
        assert not _writer_lock_is_free(migrated_db_path)
        await s.rollback()
    assert begins == ["BEGIN IMMEDIATE"]


async def test_a_commit_inside_write_tx_starts_the_next_transaction_immediate_too(
    sessionmaker: SessionMaker, engine: AsyncEngine
) -> None:
    begins = _record_begins(engine)
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key="a", value_json="1", updated_at=10))
        await s.commit()
        s.add(Setting(key="b", value_json="2", updated_at=10))
    assert begins == ["BEGIN IMMEDIATE", "BEGIN IMMEDIATE"]
    async with read_session(sessionmaker) as s:
        assert {row.key for row in await s.scalars(select(Setting))} == {"a", "b"}


# --- savepoints and RETURNING (the idempotent-insert patterns of design 5, 7.4 and 8.3) ---


def _notification(dedup_key: str) -> Notification:
    return Notification(
        channel="tg_admin",
        recipient="1",
        template_key="t",
        context_json="{}",
        body="b",
        dedup_key=dedup_key,
        status="pending",
        not_before=1,
        created_at=1,
    )


async def _insert_in_savepoint(s: AsyncSession) -> None:
    async with s.begin_nested():
        s.add(Setting(key="inside", value_json="1", updated_at=1))
        s.add(_notification("k1"))  # duplicate dedup_key
        await s.flush()


async def test_a_failed_savepoint_rolls_back_alone_and_the_outer_transaction_commits(
    sessionmaker: SessionMaker,
) -> None:
    """``isolation_level=None`` must keep SAVEPOINT working: planners rely on UNIQUE + retry."""
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key="outer", value_json="1", updated_at=1))
        s.add(_notification("k1"))
        await s.flush()
        with pytest.raises(IntegrityError):
            await _insert_in_savepoint(s)
        s.add(_notification("k2"))
    async with read_session(sessionmaker) as s:
        assert {r.key for r in await s.scalars(select(Setting))} == {"outer"}
        assert {r.dedup_key for r in await s.scalars(select(Notification))} == {"k1", "k2"}


async def test_insert_on_conflict_do_nothing_reports_whether_a_row_was_added(
    sessionmaker: SessionMaker,
) -> None:
    values = {
        "channel": "tg_admin",
        "recipient": "1",
        "template_key": "t",
        "context_json": "{}",
        "body": "b",
        "status": "pending",
        "not_before": 1,
        "created_at": 1,
    }
    async with write_tx(sessionmaker) as s:
        stmt = insert(Notification).values(dedup_key="once", **values)
        first = await s.execute(stmt.on_conflict_do_nothing(index_elements=["dedup_key"]))
        again = await s.execute(stmt.on_conflict_do_nothing(index_elements=["dedup_key"]))
    assert (first.rowcount, again.rowcount) == (1, 0)


async def test_update_returning_works_inside_write_tx(sessionmaker: SessionMaker) -> None:
    """The expiry cut of design 7.4 is one ``UPDATE ... RETURNING`` in a write transaction."""
    async with write_tx(sessionmaker) as s:
        s.add_all(
            [
                User(
                    username=name,
                    display_name=name,
                    status="active",
                    secret="00112233445566778899aabbccddeeff",
                    expires_at=expires,
                    created_at=1,
                    updated_at=1,
                )
                for name, expires in (("old", 100), ("future", 10_000), ("forever", None))
            ]
        )
    async with write_tx(sessionmaker) as s:
        rows = (
            await s.execute(
                text(
                    "UPDATE users SET rev = rev + 1, expiry_applied_at = expires_at,"
                    " updated_at = :now"
                    " WHERE status = 'active' AND is_system = 0 AND expires_at IS NOT NULL"
                    " AND expires_at <= :now"
                    " AND (expiry_applied_at IS NULL OR expiry_applied_at <> expires_at)"
                    " RETURNING username, expires_at"
                ),
                {"now": 500},
            )
        ).all()
    assert [tuple(r) for r in rows] == [("old", 100)]
    async with read_session(sessionmaker) as s:
        revs = dict((await s.execute(select(User.username, User.rev))).all())  # type: ignore[arg-type]
    assert revs == {"old": 2, "future": 1, "forever": 1}


# --- two concurrent writers ---------------------------------------------------------------


async def test_concurrent_read_modify_write_loses_no_update(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key="counter", value_json="0", updated_at=0))

    async def bump() -> None:
        async with write_tx(sessionmaker) as s:
            row = (await s.execute(select(Setting).where(Setting.key == "counter"))).scalar_one()
            await asyncio.sleep(0)  # let every other task run up to its own BEGIN
            row.value_json = str(int(row.value_json or "0") + 1)

    async with asyncio.timeout(30):
        await asyncio.gather(*(bump() for _ in range(12)))
    async with read_session(sessionmaker) as s:
        row = (await s.execute(select(Setting).where(Setting.key == "counter"))).scalar_one()
        assert row.value_json == "12"


async def test_second_writer_waits_for_the_first_to_commit(sessionmaker: SessionMaker) -> None:
    a_locked = asyncio.Event()
    release_a = asyncio.Event()
    order: list[str] = []

    async def writer_a() -> None:
        async with write_tx(sessionmaker) as s:
            s.add(Setting(key="a", value_json="1", updated_at=1))
            await s.flush()
            order.append("a-locked")
            a_locked.set()
            await release_a.wait()
            order.append("a-done")

    async def writer_b() -> None:
        await a_locked.wait()
        async with write_tx(sessionmaker) as s:
            order.append("b-locked")
            s.add(Setting(key="b", value_json="1", updated_at=2))

    async with asyncio.timeout(30):
        task_a = asyncio.create_task(writer_a())
        task_b = asyncio.create_task(writer_b())
        await a_locked.wait()
        await asyncio.sleep(0.2)  # B is now queued on the write lock
        assert order == ["a-locked"]
        release_a.set()
        await asyncio.gather(task_a, task_b)
    assert order == ["a-locked", "a-done", "b-locked"]


async def test_readers_are_not_blocked_by_a_writer_and_see_a_stable_snapshot(
    sessionmaker: SessionMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key="seed", value_json="1", updated_at=1))

    async with write_tx(sessionmaker) as writer:
        writer.add(Setting(key="pending", value_json="1", updated_at=2))
        await writer.flush()
        async with asyncio.timeout(5), read_session(sessionmaker) as reader:
            keys = {row.key for row in await reader.scalars(select(Setting))}
        assert keys == {"seed"}  # uncommitted write is invisible, but the read did not block

    async with read_session(sessionmaker) as reader:
        assert {row.key for row in await reader.scalars(select(Setting))} == {"seed", "pending"}


_INCREMENT_WORKER = """
import asyncio, sys
from sqlalchemy import select
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.db.models import Setting

async def bump(sm):
    async with write_tx(sm) as s:
        row = (await s.execute(select(Setting).where(Setting.key == "counter"))).scalar_one()
        await asyncio.sleep(0.001)  # hold the lock across an await: every other writer must wait
        row.value_json = str(int(row.value_json or "0") + 1)

async def main(path, count):
    eng = make_engine(path)
    try:
        await asyncio.gather(*(bump(make_sessionmaker(eng)) for _ in range(count)))
    finally:
        await eng.dispose()

asyncio.run(main(sys.argv[1], int(sys.argv[2])))
"""


async def test_writers_in_separate_processes_lose_no_update_and_never_time_out(
    sessionmaker: SessionMaker, migrated_db_path: Path
) -> None:
    """Web, worker and CLI are separate processes: ``BEGIN IMMEDIATE`` must queue them all."""
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key="counter", value_json="0", updated_at=0))
    processes = [
        await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            _INCREMENT_WORKER,
            str(migrated_db_path),
            "20",
            stderr=asyncio.subprocess.PIPE,
        )
        for _ in range(3)
    ]
    async with asyncio.timeout(120):
        results = [await process.communicate() for process in processes]
    for process, (_, stderr) in zip(processes, results, strict=True):
        assert process.returncode == 0, stderr.decode()
    async with read_session(sessionmaker) as s:
        row = (await s.execute(select(Setting).where(Setting.key == "counter"))).scalar_one()
        assert row.value_json == "60"


# --- assert_not_in_write_tx ---------------------------------------------------------------


def test_assert_not_in_write_tx_is_silent_outside_a_transaction() -> None:
    assert not in_write_tx()
    assert_not_in_write_tx("fetching")  # must not raise


async def test_assert_not_in_write_tx_raises_inside_write_tx(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker):
        assert in_write_tx()
        with pytest.raises(RuntimeError, match="forbidden inside write_tx"):
            assert_not_in_write_tx()
        with pytest.raises(RuntimeError, match="SSH call"):
            assert_not_in_write_tx("SSH call")
    assert not in_write_tx()
    assert_not_in_write_tx()


async def test_read_session_is_not_a_write_tx(sessionmaker: SessionMaker) -> None:
    async with read_session(sessionmaker):
        assert not in_write_tx()
        assert_not_in_write_tx()


async def test_the_guard_covers_tasks_started_inside_but_not_ones_that_outlive_it(
    sessionmaker: SessionMaker,
) -> None:
    release = asyncio.Event()

    async def probe_after_release() -> bool:
        await release.wait()
        try:
            assert_not_in_write_tx()
        except RuntimeError:
            return True
        return False

    async def probe_now() -> bool:
        try:
            assert_not_in_write_tx()
        except RuntimeError:
            return True
        return False

    async with write_tx(sessionmaker):
        late = asyncio.create_task(probe_after_release())
        assert await asyncio.create_task(probe_now()) is True
    release.set()
    # The child inherited the context, but the transaction is over: no false alarm.
    assert await late is False


async def test_write_tx_guard_is_cleared_after_an_error(sessionmaker: SessionMaker) -> None:
    with pytest.raises(ValueError, match="boom"):
        async with write_tx(sessionmaker):
            raise ValueError("boom")
    assert not in_write_tx()


async def test_write_tx_is_not_reentrant(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker):
        with pytest.raises(RuntimeError, match="not re-entrant"):
            async with write_tx(sessionmaker):
                pytest.fail("must not be entered")  # pragma: no cover
    # and the outer transaction still released its lock cleanly
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key="a", value_json="1", updated_at=1))


# --- factories ----------------------------------------------------------------------------


async def test_sessionmaker_does_not_expire_objects_on_commit(
    sessionmaker: SessionMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        row = Setting(key="a", value_json="1", updated_at=1)
        s.add(row)
    assert row.value_json == "1"  # would raise MissingGreenlet if the instance had expired


async def test_make_engine_accepts_str_and_path(migrated_db_path: Path) -> None:
    for candidate in (str(migrated_db_path), migrated_db_path):
        eng = make_engine(candidate)
        try:
            async with make_sessionmaker(eng)() as s:
                assert (await s.execute(text("SELECT 1"))).scalar_one() == 1
                await s.rollback()
        finally:
            await eng.dispose()


# --- read_session object lifetime and housekeeping outside transactions -------------------


async def test_objects_loaded_in_a_read_session_stay_readable_afterwards(
    sessionmaker: SessionMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        s.add(Setting(key="a", value_json="1", updated_at=10))
    async with read_session(sessionmaker) as s:
        row = (await s.execute(select(Setting))).scalar_one()
    # Detached but not expired: no lazy load is needed (and none is possible here).
    assert (row.key, row.value_json, row.updated_at) == ("a", "1", 10)


async def _fill_and_empty_settings(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        for idx in range(300):
            s.add(Setting(key=f"k{idx}", value_json="x" * 2000, updated_at=idx))
    async with write_tx(sessionmaker) as s:
        await s.execute(text("DELETE FROM settings"))


async def test_statements_sqlite_refuses_in_a_transaction_work_in_autocommit_mode(
    sessionmaker: SessionMaker, engine: AsyncEngine
) -> None:
    await _fill_and_empty_settings(sessionmaker)
    async with engine.connect() as conn:  # a regular (write-mode) connection: refused
        await conn.execute(text("SELECT 1"))
        with pytest.raises(OperationalError, match="locked"):
            await conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
        await conn.rollback()
    async with autocommit_connection(engine) as conn:
        busy, _, _ = (await conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))).one()
    assert busy == 0


async def test_wal_checkpoint_truncates_the_wal(
    sessionmaker: SessionMaker, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    await _fill_and_empty_settings(sessionmaker)
    assert _size(_wal_of(migrated_db_path)) > 0
    busy, _, _ = await wal_checkpoint(engine)
    assert busy == 0
    assert _size(_wal_of(migrated_db_path)) == 0
    with pytest.raises(ValueError, match="invalid wal_checkpoint mode"):
        await wal_checkpoint(engine, "BOGUS); DROP TABLE settings; --")


async def test_incremental_vacuum_shrinks_the_file_because_init_db_enabled_it(
    sessionmaker: SessionMaker, engine: AsyncEngine, migrated_db_path: Path
) -> None:
    await _fill_and_empty_settings(sessionmaker)
    await wal_checkpoint(engine)
    size_before = _size(migrated_db_path)
    async with read_session(sessionmaker) as s:
        free = (await s.execute(text("PRAGMA freelist_count"))).scalar_one()
    assert free > 100  # the deleted rows left free pages behind

    assert await incremental_vacuum(engine, pages=20) == 20
    assert await incremental_vacuum(engine) == free - 20  # every remaining free page
    assert await incremental_vacuum(engine) == 0
    await wal_checkpoint(engine)
    assert _size(migrated_db_path) < size_before
    with pytest.raises(ValueError, match="pages must be positive"):
        await incremental_vacuum(engine, pages=0)


async def test_autocommit_connection_emits_no_begin_and_leaves_no_lock(
    engine: AsyncEngine, migrated_db_path: Path
) -> None:
    begins = _record_begins(engine)
    async with autocommit_connection(engine) as conn:
        await conn.execute(text("SELECT 1"))
        assert _writer_lock_is_free(migrated_db_path)
    assert begins == []


async def test_autocommit_connection_clears_a_stale_query_only(
    sessionmaker: SessionMaker, engine: AsyncEngine
) -> None:
    async with read_session(sessionmaker) as s:
        await s.execute(select(Setting))
    async with autocommit_connection(engine) as conn:
        assert (await conn.execute(text("PRAGMA query_only"))).scalar_one() == 0


async def test_sql_errors_never_contain_statement_parameters(
    tmp_path: Path,
) -> None:
    """User secrets travel as statement parameters; they must not appear in exception text."""
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError

    from mtpanel.db.engine import init_db, make_engine, make_sessionmaker, write_tx

    path = tmp_path / "hp.db"
    init_db(path)
    secret = "00112233445566778899aabbccddeeff"
    engine = make_engine(path)
    sm = make_sessionmaker(engine)
    try:
        with pytest.raises(IntegrityError) as excinfo:
            async with write_tx(sm) as s:
                await s.execute(
                    text("INSERT INTO plans (code, name, kind) VALUES (:c, :n, 'nope')"),
                    {"c": secret, "n": "x"},
                )
        assert secret not in str(excinfo.value)
    finally:
        await engine.dispose()
