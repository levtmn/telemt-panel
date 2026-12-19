"""One-shot flash messages for Post/Redirect/Get, kept in memory per session.

A mutation handler calls :func:`flash` and redirects; the next page render pops the messages
(:func:`mtpanel.web.templating.render`). The store lives in ``app.state.flashes`` and is keyed by
the session's ``id_hash``: nothing user-controlled travels in a cookie (no forgery, no XSS
vector). The web unit is a single process (``--workers 1``, design 1.2); after a restart pending
messages are simply lost, which is harmless. The store is bounded (sessions and messages per
session).
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import Final, Literal

from starlette.requests import Request

__all__ = ["Flash", "FlashStore", "flash"]

Level = Literal["success", "info", "warning", "danger"]
LEVELS: Final = ("success", "info", "warning", "danger")
MAX_SESSIONS: Final = 256
MAX_PER_SESSION: Final = 8
MAX_TEXT: Final = 500


@dataclass(frozen=True, slots=True)
class Flash:
    level: Level
    text: str


class FlashStore:
    """Bounded in-memory ``{session id_hash: [Flash, ...]}`` with LRU eviction."""

    def __init__(self) -> None:
        self._data: OrderedDict[str, list[Flash]] = OrderedDict()

    def add(self, key: str, level: Level, text: str) -> None:
        if level not in LEVELS:
            level = "info"
        queue = self._data.setdefault(key, [])
        self._data.move_to_end(key)
        queue.append(Flash(level, text[:MAX_TEXT]))
        del queue[:-MAX_PER_SESSION]
        while len(self._data) > MAX_SESSIONS:
            self._data.popitem(last=False)

    def pop(self, key: str) -> list[Flash]:
        return self._data.pop(key, [])

    def discard(self, key: str) -> None:
        self._data.pop(key, None)

    def __len__(self) -> int:
        return len(self._data)


def flash(request: Request, text: str, level: Level = "success") -> None:
    """Queue a message for the current admin's next page (no-op for anonymous requests)."""
    auth = getattr(request.state, "auth", None)
    if auth is None:
        return
    request.app.state.flashes.add(auth.id_hash, level, text)
