"""The worker's cache of :class:`~mtpanel.telemt.TelemtClient` objects, one per node (design 5.3).

:class:`NodeClientPool` turns a ``nodes`` row into a ready client for ``http://{awg_ip}:{api_port}``:
the ``api_auth_enc`` / ``api_auth_prev_enc`` blobs are decrypted with the
:class:`~mtpanel.crypto.SecretBox` (context ``nodes.api_auth:<id>``) and handed to the client,
which retries a 401 once with the previous value during a key rotation. The entry is cached and
rebuilt (the old client closed) as soon as the endpoint or either encrypted credential changes,
so a rotation done in the UI takes effect on the next poll without a restart.

Key rotation (design 5.3)
-------------------------
The panel stores the new value as current and moves the old one to ``api_auth_prev_enc``. The
node keeps answering to the old value until its ``auth_header`` is switched. Once a node
accepts the **new** value while a previous one is stored the rotation is complete and
:meth:`NodeClientPool.promote_auth_if_confirmed` clears ``api_auth_prev_enc`` (in the caller's
write transaction, with an audit row). It never acts on any other evidence: only the client's
:attr:`~mtpanel.telemt.TelemtClient.auth_slot` of ``"current"`` counts, and the client sets it
only for a proper telemt answer (an empty ``gray_action=200`` reply or a proxy error page never
confirms a header). The credentials are compared with the database row first, so a rotation
started in the meantime is never undone.

Leases
------
Closing an ``httpx`` client breaks the requests that are running on it, and a poll that is part
way through would then report a failure of a healthy node. A poller therefore takes the client
with :meth:`NodeClientPool.lease` (``async with pool.lease(node) as client``) for the duration of
the poll: a client that is replaced (credentials or address changed) or forgotten while it is
leased stays open and is closed when the last lease ends. :meth:`NodeClientPool.client_for` hands
out an unleased client and closes a replaced one at the next call; :meth:`NodeClientPool.close`
closes everything at once (shutdown).

Secrets
-------
The decrypted values live only inside the client objects. Nothing here logs them, puts them in an
exception message or in an attribute that has a ``repr`` (the cache entry holds the *encrypted*
blobs it was built from, the client hides its credentials).
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import CryptoError, SecretBox
from mtpanel.db.models import Node
from mtpanel.domain.nodes import api_auth_context, clear_api_auth_prev
from mtpanel.telemt.client import ClientTimeouts, TelemtClient
from mtpanel.timeutil import Clock

__all__ = ["NodeClientPool", "NodeCredentialError", "node_base_url"]

_log = logging.getLogger(__name__)

TransportFactory = Callable[[str], httpx.AsyncBaseTransport | None]


class NodeCredentialError(Exception):
    """The node's stored API credential (or address) cannot be used to build a client.

    The message is a fixed text: it never contains the credential, the ciphertext or the address.
    """


def node_base_url(awg_ip: str, api_port: int) -> str:
    """``http://{awg_ip}:{api_port}`` (an IPv6 address is bracketed)."""
    host = f"[{awg_ip}]" if ":" in awg_ip else awg_ip
    return f"http://{host}:{api_port}"


@dataclass(slots=True, eq=False)
class _Entry:
    client: TelemtClient
    base_url: str
    auth_enc: bytes | None
    prev_enc: bytes | None
    leases: int = 0

    def built_from(self, base_url: str, auth_enc: bytes | None, prev_enc: bytes | None) -> bool:
        return self.base_url == base_url and self.auth_enc == auth_enc and self.prev_enc == prev_enc


class _At:
    """A clock frozen at one instant (for the audit row of :func:`clear_api_auth_prev`)."""

    def __init__(self, now: int) -> None:
        self._now = now

    def now(self) -> int:
        return self._now


def _blob(value: bytes | memoryview | None) -> bytes | None:
    return None if value is None else bytes(value)


class NodeClientPool:
    """One cached :class:`TelemtClient` per node.

    ``transport_factory(base_url)`` may return an ``httpx`` transport for a node (tests inject the
    in-process fake telemt; ``None`` means the real network); ``timeouts`` are the client's time
    limits (design 5.4). Not thread-safe: it belongs to the worker's event loop.
    """

    def __init__(
        self,
        secret_box: SecretBox,
        *,
        transport_factory: TransportFactory | None = None,
        timeouts: ClientTimeouts | None = None,
    ) -> None:
        self._box = secret_box
        self._transport_factory = transport_factory
        self._timeouts = timeouts
        self._entries: dict[int, _Entry] = {}
        self._retired: list[_Entry] = []

    # -- clients -----------------------------------------------------------

    async def client_for(self, node: Node) -> TelemtClient:
        """The client of ``node`` (cached; rebuilt when the endpoint or a credential changed).

        Raises :class:`NodeCredentialError` when the stored credential cannot be decrypted or is
        not a valid header value (the cached client of older credentials is dropped first: it
        must not keep polling with a value the database no longer holds). The client is not
        leased: use :meth:`lease` when it must survive a concurrent replacement.
        """
        await self._reap()
        try:
            return self._entry_for(node).client
        finally:
            await self._reap()  # the replaced client is closed even when the new one fails

    @asynccontextmanager
    async def lease(self, node: Node) -> AsyncIterator[TelemtClient]:
        """The client of ``node`` for the duration of a ``with`` block (see the module docstring).

        Same errors as :meth:`client_for`. The client cannot be closed under the block by a
        replacement or :meth:`forget`; it is closed as soon as the last lease of a retired client
        ends (also when the block raises or is cancelled).
        """
        await self._reap()
        try:
            entry = self._entry_for(node)
            entry.leases += 1  # synchronously after the lookup: no await in between
        finally:
            await self._reap()
        try:
            yield entry.client
        finally:
            entry.leases -= 1
            await self._reap()

    def _entry_for(self, node: Node) -> _Entry:
        """The cached entry of ``node``, built (and the old one retired) when its row changed.

        Synchronous on purpose: a lookup and the lease taken right after it cannot be separated.
        """
        base_url = node_base_url(node.awg_ip, node.api_port)
        auth_enc = _blob(node.api_auth_enc)
        prev_enc = _blob(node.api_auth_prev_enc)
        entry = self._entries.get(node.id)
        if entry is not None and entry.built_from(base_url, auth_enc, prev_enc):
            return entry
        if entry is not None:
            self._retired.append(self._entries.pop(node.id))
        client = self._build(node.id, base_url, auth_enc, prev_enc)
        built = self._entries[node.id] = _Entry(client, base_url, auth_enc, prev_enc)
        return built

    def _build(
        self, node_id: int, base_url: str, auth_enc: bytes | None, prev_enc: bytes | None
    ) -> TelemtClient:
        context = api_auth_context(node_id)
        auth: str | None = None
        prev: str | None = None
        try:
            if auth_enc is not None:
                auth = self._box.open_str(auth_enc, context)
        except CryptoError:
            raise NodeCredentialError("the node's API credential cannot be decrypted") from None
        if auth is not None and prev_enc is not None:
            try:
                prev = self._box.open_str(prev_enc, context)
            except CryptoError:
                _log.warning(
                    "node %s: the previous API credential cannot be decrypted; ignoring it",
                    node_id,
                )
        transport = None if self._transport_factory is None else self._transport_factory(base_url)
        try:
            return TelemtClient(
                base_url,
                auth,
                auth_header_prev=prev,
                transport=transport,
                timeouts=self._timeouts,
            )
        except ValueError:
            raise NodeCredentialError(
                "the node's API address or credential is not usable"
            ) from None

    async def promote_auth_if_confirmed(
        self, node_id: int, session: AsyncSession, *, now: int | None = None
    ) -> bool:
        """Finish a key rotation: clear ``api_auth_prev_enc`` once the node accepted the new value.

        True when the previous credential was cleared. Call it inside the caller's ``write_tx``
        (it writes the row and an audit entry, never commits). It acts only when the cached
        client of ``node_id`` was built with a previous credential **and** its ``auth_slot`` is
        ``"current"`` (the node answered to the new value), and only when the row still holds
        exactly the credentials that client was built from (a newer rotation is left alone).
        ``now`` stamps the audit row (the wall clock when omitted).
        """
        entry = self._entries.get(node_id)
        if entry is None or entry.prev_enc is None or entry.client.auth_slot != "current":
            return False
        row = (
            await session.execute(
                select(Node.api_auth_enc, Node.api_auth_prev_enc).where(Node.id == node_id)
            )
        ).first()
        if row is None:
            return False
        if _blob(row[0]) != entry.auth_enc or _blob(row[1]) != entry.prev_enc:
            return False
        clock: Clock | None = None if now is None else _At(now)
        await clear_api_auth_prev(session, node_id, actor="worker", clock=clock)
        _log.info(
            "node %s: the new API credential is confirmed; the previous one was dropped", node_id
        )
        return True

    # -- lifecycle ---------------------------------------------------------

    def forget(self, node_id: int) -> None:
        """Drop the cached client of a node (paused, removed...).

        It is closed on the next call, or when its last lease ends if a poll still holds it.
        """
        entry = self._entries.pop(node_id, None)
        if entry is not None:
            self._retired.append(entry)

    async def _reap(self) -> None:
        """Close the retired clients nobody leases; a leased one waits for its last lease."""
        closing = [entry for entry in self._retired if entry.leases == 0]
        if not closing:
            return
        self._retired = [entry for entry in self._retired if entry.leases > 0]
        for entry in closing:
            await entry.client.aclose()

    async def close(self) -> None:
        """Close every client at once, leased ones included (shutdown; idempotent)."""
        for node_id in list(self._entries):
            self.forget(node_id)
        retired, self._retired = self._retired, []
        for entry in retired:
            await entry.client.aclose()
