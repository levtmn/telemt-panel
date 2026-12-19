"""Pytest fixtures of the fake telemt (import them into a ``conftest.py`` or a test module).

``fake_clock``
    A :class:`~mtpanel.timeutil.FakeClock` at its default start; every node made by ``fake_node``
    shares it unless ``clock=`` is given, so one ``fake_clock.advance(...)`` moves a whole fleet.
``fake_node``
    A factory ``fake_node(name="node-a", **state_kwargs) -> FakeNode``. Keyword arguments go to
    :class:`~tests.integration.fake_telemt.state.FakeTelemtState` (``initial_users``,
    ``tls_domain``, ``runtime_lag_seconds``, ``auth_header``...). All nodes (and the clients made
    with ``node.client()``) are closed after the test.

Usage in a test module::

    from tests.integration.fake_telemt.fixtures import fake_clock, fake_node  # noqa: F401
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest
import pytest_asyncio

from mtpanel.timeutil import FakeClock
from tests.integration.fake_telemt.node import FakeNode, make_node

__all__ = ["fake_clock", "fake_node"]


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest_asyncio.fixture
async def fake_node(fake_clock: FakeClock) -> AsyncIterator[Callable[..., FakeNode]]:
    nodes: list[FakeNode] = []

    def factory(name: str = "node-a", *, clock: FakeClock | None = None, **kwargs: Any) -> FakeNode:
        node = make_node(name, clock or fake_clock, **kwargs)
        nodes.append(node)
        return node

    yield factory
    for node in nodes:
        await node.aclose()
