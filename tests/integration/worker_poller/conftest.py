# ruff: noqa: F401, F811  (fixtures are used by name)
"""Fixtures of the poller integration tests: a ``Fleet`` on a migrated temp database."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.timeutil import FakeClock
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode
from tests.integration.worker_poller.support import Fleet


@pytest_asyncio.fixture
async def fleet(
    sessionmaker: async_sessionmaker[AsyncSession],
    fake_clock: FakeClock,
    fake_node: Callable[..., FakeNode],
) -> AsyncIterator[Fleet]:
    world = Fleet(sessionmaker, fake_clock, fake_node)
    try:
        yield world
    finally:
        await world.aclose()


@pytest.fixture
def template_db(_template_db: Path) -> Path:
    """The migrated template database (a file to copy for a fresh database per example)."""
    return _template_db
