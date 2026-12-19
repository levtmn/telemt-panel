# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""``domain.node_lifecycle``: node references for the command line and removing the API key."""

from __future__ import annotations

import json
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Node
from mtpanel.domain import node_lifecycle as lc
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.errors import Conflict, NotFound
from mtpanel.domain.node_lifecycle import (
    AmbiguousNodeRef,
    TransitionRefused,
    clear_api_auth,
    resolve_node,
)
from mtpanel.timeutil import FakeClock
from tests.unit.test_domain_support import (
    ACTOR,
    audit_rows,
    audit_text,
    make_box,
    make_clock,
    make_node,
)

SECRET = "Zk3-obviously-fake-auth-header-1"
OLD_SECRET = "Qm9-obviously-fake-old-header-2"
NOW = make_clock().now()


async def two_nodes(session: AsyncSession) -> tuple[int, int]:
    a = await make_node(session, name="alpha", awg_ip="10.66.0.11")
    b = await make_node(session, name="beta", awg_ip="10.66.0.12", public_ipv4="1.1.1.1")
    return a.id, b.id


async def rename(session: AsyncSession, node_id: int, name: str) -> None:
    await session.execute(
        text("UPDATE nodes SET name = :n WHERE id = :i"), {"n": name, "i": node_id}
    )


# --- resolve_node ---------------------------------------------------------------------------


async def test_resolve_by_name_and_by_id(session: AsyncSession) -> None:
    a, b = await two_nodes(session)
    assert (await resolve_node(session, "alpha")).id == a
    assert (await resolve_node(session, "beta")).id == b
    assert (await resolve_node(session, str(a))).name == "alpha"
    assert (await resolve_node(session, f" {b} ")).name == "beta"  # whitespace is trimmed
    assert (await resolve_node(session, f"id:{a}")).id == a
    assert (await resolve_node(session, "name:beta")).id == b


UNKNOWN_REFS = [
    *(
        "",
        "   ",
        "gamma",
        "0",
        "-1",
        "99",
        "id:99",
        "id:",
        "id:abc",
        "name:",
        "name:gamma",
        "ALPHA",
    ),
    *("1" * 40, "id:" + "9" * 40, "١", "id:١"),  # absurdly long numbers, an Arabic-Indic digit
    *("alpha; DROP TABLE nodes", "%", "alpha\x00", "../alpha", "name:alpha:x"),
]


@pytest.mark.parametrize("ref", UNKNOWN_REFS)
async def test_unknown_references_are_not_found(session: AsyncSession, ref: str) -> None:
    await two_nodes(session)
    with pytest.raises(NotFound):
        await resolve_node(session, ref)


async def test_a_name_that_is_also_another_nodes_id_is_ambiguous(session: AsyncSession) -> None:
    a, b = await two_nodes(session)
    await rename(session, b, str(a))  # node b is now *named* like node a's id
    with pytest.raises(AmbiguousNodeRef) as info:
        await resolve_node(session, str(a))
    error = info.value
    assert isinstance(error, Conflict)
    assert set(error.candidates) == {(a, "alpha"), (b, str(a))}
    assert f"id:{a}" in error.message_en and f"name:{a}" in error.message_en
    assert "нескольким" in error.message
    assert (await resolve_node(session, f"id:{a}")).id == a
    assert (await resolve_node(session, f"name:{a}")).id == b


async def test_a_numeric_name_without_a_clash_resolves_by_name(session: AsyncSession) -> None:
    _, b = await two_nodes(session)
    await rename(session, b, "777")  # no node has id 777
    assert (await resolve_node(session, "777")).id == b
    assert (await resolve_node(session, f"id:{b}")).id == b


async def test_a_node_whose_name_is_its_own_id_is_not_ambiguous(session: AsyncSession) -> None:
    a, _ = await two_nodes(session)
    await rename(session, a, str(a))
    assert (await resolve_node(session, str(a))).id == a


async def test_removed_nodes_are_resolved_too(session: AsyncSession) -> None:
    a, _ = await two_nodes(session)
    await session.execute(text("UPDATE nodes SET status = 'removed' WHERE id = :i"), {"i": a})
    found = await resolve_node(session, "alpha")
    assert (found.id, found.status) == (a, "removed")
    with pytest.raises(TransitionRefused, match="удалена"):
        await lc.start_observing(session, found.id, actor=ACTOR)


# --- clear_api_auth -------------------------------------------------------------------------


async def stored(session: AsyncSession, node_id: int) -> Node:
    return (
        await session.execute(
            select(Node).where(Node.id == node_id).execution_options(populate_existing=True)
        )
    ).scalar_one()


async def test_clear_removes_both_credentials_and_audits_without_the_value(
    session: AsyncSession,
) -> None:
    node = await make_node(session)
    box = make_box()
    await nodes_domain.set_api_auth(session, node.id, OLD_SECRET, box=box, actor=ACTOR)
    await nodes_domain.set_api_auth(session, node.id, SECRET, box=box, actor=ACTOR)
    assert (await stored(session, node.id)).api_auth_prev_enc is not None

    row = await clear_api_auth(session, node.id, actor="admin:2", clock=FakeClock(NOW + 40))
    assert (row.has_api_auth, row.has_api_auth_prev) == (False, False)
    assert row.updated_at == NOW + 40
    after = await stored(session, node.id)
    assert (after.api_auth_enc, after.api_auth_prev_enc) == (None, None)
    (entry,) = await audit_rows(session, "node.api_auth_clear")
    assert (entry.actor, entry.entity_type, entry.entity_id) == ("admin:2", "node", node.id)
    assert entry.at == NOW + 40
    assert json.loads(entry.diff_json or "") == {"credential": "cleared", "previous_cleared": True}
    blob = await audit_text(session)
    assert SECRET not in blob and OLD_SECRET not in blob


async def test_clear_without_a_previous_credential(session: AsyncSession) -> None:
    node = await make_node(session)
    await nodes_domain.set_api_auth(session, node.id, SECRET, box=make_box(), actor=ACTOR)
    await clear_api_auth(session, node.id, actor=ACTOR, clock=make_clock())
    (entry,) = await audit_rows(session, "node.api_auth_clear")
    assert json.loads(entry.diff_json or "")["previous_cleared"] is False


async def test_clear_is_a_no_op_without_a_credential(session: AsyncSession) -> None:
    node = await make_node(session)
    before = (await stored(session, node.id)).updated_at
    row = await clear_api_auth(session, node.id, actor=ACTOR, clock=FakeClock(NOW + 999))
    assert row.updated_at == before
    assert await audit_rows(session, "node.api_auth_clear") == []


async def test_clear_removes_a_lone_previous_credential(session: AsyncSession) -> None:
    node = await make_node(session)
    await session.execute(
        text("UPDATE nodes SET api_auth_prev_enc = :b WHERE id = :i"),
        {"b": b"x" * 40, "i": node.id},
    )
    await clear_api_auth(session, node.id, actor=ACTOR, clock=make_clock())
    assert (await stored(session, node.id)).api_auth_prev_enc is None
    assert len(await audit_rows(session, "node.api_auth_clear")) == 1


async def test_clear_refuses_a_removed_node_and_an_unknown_id(session: AsyncSession) -> None:
    node = await make_node(session)
    await session.execute(text("UPDATE nodes SET status = 'removed' WHERE id = :i"), {"i": node.id})
    with pytest.raises(TransitionRefused) as info:
        await clear_api_auth(session, node.id, actor=ACTOR)
    assert info.value.action == "clear-api-auth"
    with pytest.raises(NotFound):
        await clear_api_auth(session, 4242, actor=ACTOR)


async def test_a_credential_can_be_set_again_after_a_clear(session: AsyncSession) -> None:
    node = await make_node(session)
    box = make_box()
    await nodes_domain.set_api_auth(session, node.id, SECRET, box=box, actor=ACTOR)
    await clear_api_auth(session, node.id, actor=ACTOR, clock=make_clock())
    await nodes_domain.set_api_auth(session, node.id, SECRET, box=box, actor=ACTOR)
    assert await nodes_domain.get_api_auth(session, node.id, box=box) == SECRET
    assert await nodes_domain.get_api_auth_prev(session, node.id, box=box) is None


def test_the_public_api_is_exported() -> None:
    exported: list[Any] = sorted(lc.__all__)
    assert exported == sorted(set(exported))  # no duplicates
    for name in exported:
        assert hasattr(lc, name), name


@pytest.mark.parametrize("status", ["new", "provisioning", "active", "error", "paused", "exploded"])
def test_ensure_live_lets_every_status_but_removed_through(status: str) -> None:
    lc.ensure_live(status, "set-api-auth")


def test_ensure_live_refuses_a_removed_node_in_both_languages() -> None:
    with pytest.raises(TransitionRefused) as info:
        lc.ensure_live("removed", "set-api-auth")
    assert isinstance(info.value, Conflict)
    assert (info.value.status, info.value.action) == ("removed", "set-api-auth")
    assert info.value.message == "Нода удалена из реестра"
    assert info.value.message_en == "the node was removed from the registry"
