"""Request-scoped access to the observe-mode notice (see :mod:`mtpanel.domain.observe_banner`).

``load_observe_banner`` is a FastAPI dependency: it reads the live nodes once per request
(through a short read session that is closed before the handler runs), keeps the text on
``request.state`` and ``base_context`` puts it into every template as ``observe_text``.
"""

from __future__ import annotations

from fastapi import Request

from mtpanel.db.engine import read_session
from mtpanel.domain.observe_banner import load_banner_text
from mtpanel.web.deps import Sessionmaker

__all__ = ["load_observe_banner", "observe_text_of"]

_ATTR = "observe_banner_text"
_LOADED = "observe_banner_loaded"


def observe_text_of(request: Request) -> str | None:
    """The notice computed for this request; ``None`` when it was not loaded or there is none."""
    value: str | None = getattr(request.state, _ATTR, None)
    return value


async def load_observe_banner(request: Request, sm: Sessionmaker) -> str | None:
    """Compute the notice once per request (cached on ``request.state``)."""
    if getattr(request.state, _LOADED, False):
        return observe_text_of(request)
    async with read_session(sm) as session:
        text = await load_banner_text(session)
    setattr(request.state, _ATTR, text)
    setattr(request.state, _LOADED, True)
    return text
