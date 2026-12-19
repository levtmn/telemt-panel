"""The «observe mode» notice shown on the admin pages that change configuration.

One query, one rule: the notice is about **live** nodes (``status != 'removed'``) that are in mode
``observe``. With all of them observing the old wording stays; with a mix the notice names the
observing nodes; with every node managed (or no nodes at all) there is nothing to say.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import NodeMode, NodeStatus
from mtpanel.db.models import Node

__all__ = ["ALL_OBSERVE_TEXT", "banner_text", "load_banner_text"]

ALL_OBSERVE_TEXT: Final = (
    "Режим наблюдения: изменения сохраняются в панели и пока не отправляются на ноды."
)


def banner_text(live_nodes: Sequence[tuple[str, str]]) -> str | None:
    """The notice for ``(name, mode)`` pairs of the live nodes; ``None`` when there is none."""
    observing = sorted(name for name, mode in live_nodes if mode == NodeMode.OBSERVE.value)
    if not observing:
        return None
    if len(observing) == len(live_nodes):
        return ALL_OBSERVE_TEXT
    return f"Наблюдение: {', '.join(observing)} — изменения туда пока не отправляются."


async def load_banner_text(session: AsyncSession) -> str | None:
    """Read the live nodes (one query) and build the notice."""
    rows = (
        await session.execute(
            select(Node.name, Node.mode).where(Node.status != NodeStatus.REMOVED.value)
        )
    ).all()
    return banner_text([(name, mode) for name, mode in rows])
