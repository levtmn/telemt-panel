"""Test-local helpers of the review tests: a transport that rewrites a node's JSON answers.

The fake telemt is high-fidelity and therefore refuses to say the things a hostile or broken node
could say (an out-of-range counter, a gigantic revision...). ``rewriting`` wraps the transport the
pool uses for a node and lets a test change the decoded ``data`` / envelope of chosen paths, so the
pollers see exactly those bytes.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx

from mtpanel.worker.clients import node_base_url
from tests.integration.worker_poller.support import Fleet

Envelope = dict[str, Any]


class RewritingTransport(httpx.AsyncBaseTransport):
    """Wraps ``inner``; ``rules`` maps a request path to ``fn(envelope) -> envelope | bytes``."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner
        self.rules: dict[str, Callable[[Envelope], Envelope | bytes]] = {}
        self.calls: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self._inner.handle_async_request(request)
        path = request.url.path
        self.calls.append(path)
        rule = self.rules.get(path)
        if rule is None:
            return response
        await response.aread()
        try:
            envelope = json.loads(response.content)
        except ValueError:
            return response
        result = rule(envelope)
        body = result if isinstance(result, bytes) else json.dumps(result).encode()
        headers = [(k, v) for k, v in response.headers.items() if k.lower() != "content-length"]
        headers.append(("content-length", str(len(body))))
        return httpx.Response(response.status_code, headers=headers, content=body)

    async def aclose(self) -> None:
        await self._inner.aclose()


def rewriting(fleet: Fleet, node: str) -> RewritingTransport:
    """Install (once) and return the rewriting transport of ``node`` (before its first poll)."""
    url = node_base_url(fleet.node_ips[node], 9091)
    current = fleet.transports[url]
    if isinstance(current, RewritingTransport):
        return current
    wrapped = RewritingTransport(current)
    fleet.transports[url] = wrapped
    return wrapped


def set_data(**fields: Any) -> Callable[[Envelope], Envelope]:
    """A rule that updates ``envelope['data']`` (a dict) with ``fields``."""

    def rule(envelope: Envelope) -> Envelope:
        envelope["data"].update(fields)
        return envelope

    return rule


def set_user_fields(username: str | None = None, **fields: Any) -> Callable[[Envelope], Envelope]:
    """A rule that updates the listed fields of one user (or of every user) of ``/v1/users``."""

    def rule(envelope: Envelope) -> Envelope:
        for user in envelope["data"]:
            if username is None or user["username"] == username:
                user.update(fields)
        return envelope

    return rule
