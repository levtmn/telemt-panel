"""A fake telemt node as one object: state, failure plan, ASGI app and an ``httpx`` transport.

``make_node(name, clock)`` builds it; several nodes may share one ``FakeClock`` (a fleet).
``node.client()`` returns a ``TelemtClient`` already wired to the node (base URL, the node's
current ``auth_header``, the in-process transport) and closes it with the node
(``await node.aclose()``).
"""

from __future__ import annotations

from typing import Any

import httpx

from mtpanel.telemt.client import ClientTimeouts, TelemtClient
from mtpanel.timeutil import FakeClock
from tests.integration.fake_telemt.app import FakeTelemtTransport, build_app
from tests.integration.fake_telemt.failures import ASGIApp, FailurePlan
from tests.integration.fake_telemt.state import FakeTelemtState, RequestRecord

__all__ = ["TEST_TIMEOUTS", "FakeNode", "make_node"]

#: Generous enough for a loaded CI machine, short enough that a bug cannot hang the suite.
TEST_TIMEOUTS = ClientTimeouts(total=5.0)

_UNSET: Any = object()


class FakeNode:
    """One fake telemt: ``.state`` (control API and assertions), ``.failures`` (injection),
    ``.transport`` (``httpx``), ``.base_url``, ``.app`` (ASGI)."""

    def __init__(self, state: FakeTelemtState, failures: FailurePlan, *, base_url: str) -> None:
        self.name = state.name
        self.state = state
        self.failures = failures
        self.app: ASGIApp = build_app(state, failures)
        self.transport = FakeTelemtTransport(self.app)
        self.base_url = base_url
        self._clients: list[TelemtClient] = []

    @property
    def auth_header(self) -> str | None:
        """The ``Authorization`` value the node currently expects."""
        return self.state.auth_header

    @property
    def requests(self) -> list[RequestRecord]:
        """Requests the application received (those the failure plan let through)."""
        return self.state.requests

    def client(
        self,
        *,
        auth_header: str | None = _UNSET,
        auth_header_prev: str | None = None,
        timeouts: ClientTimeouts | None = None,
        **kwargs: Any,
    ) -> TelemtClient:
        """A client of this node; ``auth_header`` defaults to what the node expects."""
        client = TelemtClient(
            self.base_url,
            self.auth_header if auth_header is _UNSET else auth_header,
            auth_header_prev=auth_header_prev,
            transport=self.transport,
            timeouts=timeouts or TEST_TIMEOUTS,
            **kwargs,
        )
        self._clients.append(client)
        return client

    def http(self, **kwargs: Any) -> httpx.AsyncClient:
        """A bare ``httpx`` client on the in-process transport (to test the fake itself)."""
        return httpx.AsyncClient(transport=self.transport, base_url=self.base_url, **kwargs)

    async def aclose(self) -> None:
        for client in self._clients:
            await client.aclose()
        self._clients.clear()
        await self.transport.aclose()


def make_node(
    name: str,
    clock: FakeClock,
    *,
    auth_header: str | None = _UNSET,
    port: int = 9091,
    **state_kwargs: Any,
) -> FakeNode:
    """Build a node. ``auth_header`` defaults to ``fake-auth-<name>`` (pass ``None`` for a node
    without API auth); the other keyword arguments go to :class:`FakeTelemtState`."""
    header = f"fake-auth-{name}" if auth_header is _UNSET else auth_header
    state = FakeTelemtState(name, clock, auth_header=header, **state_kwargs)
    return FakeNode(state, FailurePlan(), base_url=f"http://{name}.fake-telemt.test:{port}")
