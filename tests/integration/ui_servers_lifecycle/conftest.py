# ruff: noqa: F401  (imported fixtures are used by name)
"""Fixtures and helpers of the server-lifecycle UI tests (the "Наблюдение" section of the card).

The logged-in client (``ui``), the injected ``SecretBox`` and the seeded ``world`` (two nodes,
``node-1`` and ``node-2``, both ``status='new'``) are the ones of the catalog UI tests; this module
adds database peeks and the small HTML helpers these tests need.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select, update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Node
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.ui_catalog.conftest import (
    ALL_SECRETS,
    API_KEY,
    ESCAPED_MARKERS,
    XSS,
    Ui,
    World,
    assert_no_active_content,
    audit_rows,
    box,
    flash_texts,
    make_world,
    text_of,
    ui,
    world,
)
from tests.integration.worker_poller.conftest import fleet
from tests.unit.test_web_harness import (
    WebEnv,
    fast_argon2,
    web_env,
)

OBSERVE_ACTIONS = ("start", "pause", "resume")


async def set_node(env: WebEnv, node_id: int, **columns: Any) -> None:
    """Change columns of a node directly (a status the UI cannot reach, a hostile name...)."""
    async with write_tx(env.sm) as session:
        await session.execute(update(Node).where(Node.id == node_id).values(**columns))


async def get_node_row(env: WebEnv, node_id: int) -> Node:
    async with read_session(env.sm) as session:
        node = (await session.execute(select(Node).where(Node.id == node_id))).scalar_one()
        session.expunge(node)
        return node


async def lifecycle_audit(env: WebEnv) -> list[AuditLog]:
    """The ``node.observe_*`` audit rows (oldest first), whoever wrote them."""
    async with read_session(env.sm) as session:
        stmt = select(AuditLog).where(AuditLog.action.like("node.observe_%")).order_by(AuditLog.id)
        return list((await session.execute(stmt)).scalars())


def observe_forms(page: str) -> list[str]:
    """Actions of the ``/servers/<id>/observe/<verb>`` forms on a page."""
    return re.findall(r'<form[^>]*\baction="(/servers/\d+/observe/\w+)"', page)


def observe_buttons(page: str) -> list[str]:
    """Visible labels of the buttons inside the observe forms."""
    forms = re.findall(
        r'<form[^>]*\baction="/servers/\d+/observe/\w+"[^>]*>(.*?)</form>', page, flags=re.DOTALL
    )
    return [text_of(form) for form in forms]


def observing_state(page: str) -> str | None:
    """The state badge text of the "Наблюдение" section."""
    match = re.search(r'<span class="badge text-bg-\w+" id="observing-state">(.*?)</span>', page)
    return match.group(1) if match else None


def observing_tone(page: str) -> str | None:
    """The Bootstrap tone class of the state badge (``text-bg-<tone>``)."""
    match = re.search(r'<span class="badge text-bg-(\w+)" id="observing-state">', page)
    return match.group(1) if match else None
