"""Builders shared by the ``test_sync_queue*`` tests, plus tests of the builders themselves.

Rows are inserted directly (no domain functions) so that every column the dirty query looks at can
be set precisely. The secrets are obviously fake.
"""

from __future__ import annotations

import itertools
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Node, NodeUserState, User

_SEQ = itertools.count(1)

NOW = 1_800_000_000
SECRET_A = "00112233445566778899aabbccddeeff"
SECRET_B = "ffeeddccbbaa99887766554433221100"
SECRET_C = "0123456789abcdef0123456789abcdef"


def secret_of(index: int) -> str:
    return f"{index:032x}"


async def mk_node(
    session: AsyncSession,
    name: str = "n1",
    *,
    mode: str = "managed",
    status: str = "active",
    **columns: Any,
) -> Node:
    index = next(_SEQ)
    node = Node(
        name=name,
        status=status,
        mode=mode,
        public_ipv4=f"198.51.100.{index % 250 + 1}",
        awg_ip=f"10.66.{index // 250}.{index % 250 + 1}",
        tls_domain="tls.example.com",
        created_at=NOW,
        updated_at=NOW,
    )
    for key, value in columns.items():
        setattr(node, key, value)
    session.add(node)
    await session.flush()
    return node


async def mk_user(
    session: AsyncSession,
    name: str = "alice",
    *,
    status: str = "active",
    expires_at: int | None = None,
    rev: int = 1,
    secret: str | None = None,
    is_system: bool = False,
    **columns: Any,
) -> User:
    user = User(
        username=name,
        display_name=name,
        is_system=is_system,
        status=status,
        secret=secret or secret_of(next(_SEQ) + 1000),
        expires_at=expires_at,
        rev=rev,
        created_at=NOW,
        updated_at=NOW,
    )
    for key, value in columns.items():
        setattr(user, key, value)
    session.add(user)
    await session.flush()
    return user


async def mk_state(session: AsyncSession, node: Node, user: User, **columns: Any) -> NodeUserState:
    row = NodeUserState(node_id=node.id, user_id=user.id, applied_rev=0)
    for key, value in columns.items():
        setattr(row, key, value)
    session.add(row)
    await session.flush()
    return row


async def state_of(session: AsyncSession, node: Node, user: User) -> NodeUserState:
    row = (
        await session.execute(
            select(NodeUserState)
            .where(NodeUserState.node_id == node.id, NodeUserState.user_id == user.id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    return row


async def test_builders_create_rows(session: AsyncSession) -> None:
    node = await mk_node(session, "alpha", sync_paused=True)
    user = await mk_user(session, "bob", rev=3)
    row = await mk_state(session, node, user, applied_rev=2)
    assert (node.mode, node.sync_paused, user.rev, row.applied_rev) == ("managed", True, 3, 2)
    assert (await state_of(session, node, user)).attempts == 0
