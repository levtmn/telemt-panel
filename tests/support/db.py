"""Shared database fixtures (registered as a pytest plugin in ``tests/conftest.py``).

``db_path``
    A not-yet-existing file in the test's temporary directory.
``migrated_db_path``
    That path after ``init_db`` (a new database migrated to head, ``auto_vacuum=INCREMENTAL``).
    Building one costs a full Alembic run, so a session-scoped template is created once and
    every test gets a byte copy of it; the template itself is produced by ``init_db``.
``engine`` / ``sessionmaker`` / ``session``
    An async engine on the migrated database, its session factory, and one plain session
    (rolled back and closed after the test). Each test has its own file, so tests cannot
    see each other's rows.
"""

from __future__ import annotations

import shutil
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.db.engine import init_db, make_engine, make_sessionmaker


@pytest.fixture(scope="session")
def _template_db(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("db-template") / "template.db"
    init_db(path)
    return path


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    """Path of a database file that does not exist yet."""
    return tmp_path / "mtpanel.db"


@pytest.fixture
def migrated_db_path(db_path: Path, _template_db: Path) -> Path:
    """Path of a database created by ``init_db`` (migrated to head)."""
    shutil.copy(_template_db, db_path)  # copies the 0640 mode init_db gave the template
    return db_path


@pytest_asyncio.fixture
async def engine(migrated_db_path: Path) -> AsyncIterator[AsyncEngine]:
    eng = make_engine(migrated_db_path)
    try:
        yield eng
    finally:
        await eng.dispose()


@pytest.fixture
def sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return make_sessionmaker(engine)


@pytest_asyncio.fixture
async def session(sessionmaker: async_sessionmaker[AsyncSession]) -> AsyncIterator[AsyncSession]:
    async with sessionmaker() as s:
        try:
            yield s
        finally:
            await s.rollback()
