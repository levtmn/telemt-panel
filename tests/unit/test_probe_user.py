# ruff: noqa: PT018  (compound asserts keep the failing operand readable; divider lines)
"""The hidden ``_probe`` system user (design 7.2)."""

from __future__ import annotations

import json
import re

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.models import AuditLog, NodeUserState, User
from mtpanel.domain import users as users_domain
from mtpanel.domain.desired import SYSTEM_LIMITS, Present, Snapshot, desired
from mtpanel.domain.errors import Conflict, NotFound, ValidationError
from mtpanel.domain.probe_user import PROBE_USERNAME, ensure_probe_user, rotate_probe_secret
from mtpanel.timeutil import FakeClock
from tests.unit.test_node_mode_support import ACTOR, NOW, SECRET_A, SECRET_B, mk_node, mk_user

CLOCK = FakeClock(NOW)


async def audits(session: AsyncSession) -> list[AuditLog]:
    return list((await session.scalars(select(AuditLog).order_by(AuditLog.id))).all())


async def test_creates_a_hidden_system_user(session: AsyncSession) -> None:
    node = await mk_node(session, "a")
    user = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    assert user.username == PROBE_USERNAME == "_probe"
    assert user.is_system is True
    assert user.plan_id is None and user.expires_at is None
    assert user.status == "active" and user.rev == 1
    assert re.fullmatch(r"[0-9a-f]{32}", user.secret)
    assert (user.created_at, user.notify_email, user.notify_telegram) == (NOW, False, False)
    state = (
        await session.execute(
            select(NodeUserState).where(
                NodeUserState.user_id == user.id, NodeUserState.node_id == node.id
            )
        )
    ).scalar_one()
    assert state.applied_rev == 0


async def test_is_idempotent(session: AsyncSession) -> None:
    first = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    secret = first.secret
    second = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    assert second.id == first.id and second.secret == secret and second.rev == 1
    assert [a.action for a in await audits(session)] == ["user.probe_create"]


async def test_secret_is_random_per_database(session: AsyncSession) -> None:
    a = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    assert a.secret != "0" * 32
    secrets_seen = {a.secret}
    for _ in range(20):
        await session.delete(a)
        await session.flush()
        a = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
        secrets_seen.add(a.secret)
    assert len(secrets_seen) == 21


async def test_desired_state_applies_system_limits(session: AsyncSession) -> None:
    user = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    want = desired(
        Snapshot(
            status=user.status,
            expires_at=user.expires_at,
            secret=user.secret,
            is_system=user.is_system,
            node_status="active",
        ),
        NOW,
    )
    assert isinstance(want, Present) and want.enabled and want.limits == SYSTEM_LIMITS


async def test_audit_has_the_fingerprint_not_the_secret(session: AsyncSession) -> None:
    user = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    (row,) = await audits(session)
    blob = f"{row.summary} {row.diff_json}"
    assert user.secret not in blob
    assert secret_fingerprint(user.secret) in blob
    assert row.actor == ACTOR and row.entity_id == user.id


async def test_an_ordinary_user_named_probe_is_a_conflict(session: AsyncSession) -> None:
    await mk_user(session, "_probe", is_system=False)
    with pytest.raises(Conflict):
        await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)


async def test_repairs_a_disabled_or_expiring_probe(session: AsyncSession) -> None:
    probe = await mk_user(session, "_probe", is_system=True, status="disabled", expires_at=NOW)
    again = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    assert again.id == probe.id
    assert (again.status, again.expires_at, again.rev) == ("active", None, 2)
    assert [a.action for a in await audits(session)] == ["user.probe_repair"]
    await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    assert (await audits(session))[-1].action == "user.probe_repair" and len(
        await audits(session)
    ) == 1


async def test_rotate_bumps_rev_and_audits_fingerprints(session: AsyncSession) -> None:
    user = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    old = user.secret
    clock = FakeClock(NOW + 100)
    rotated = await rotate_probe_secret(session, actor=ACTOR, clock=clock)
    assert rotated.id == user.id and rotated.secret != old
    assert (rotated.rev, rotated.secret_rotated_at, rotated.updated_at) == (2, NOW + 100, NOW + 100)
    row = (await audits(session))[-1]
    assert row.action == "user.probe_rotate"
    blob = f"{row.summary} {row.diff_json}"
    assert old not in blob and rotated.secret not in blob
    diff = json.loads(row.diff_json or "{}")
    assert diff["secret_fp"] == {
        "from": secret_fingerprint(old),
        "to": secret_fingerprint(rotated.secret),
    }
    assert diff["rev"] == 2


async def test_rotate_to_a_given_secret_and_validation(session: AsyncSession) -> None:
    await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    user = await rotate_probe_secret(session, actor=ACTOR, clock=CLOCK, secret=SECRET_A.upper())
    assert user.secret == SECRET_A
    for bad in ("", "short", "z" * 32, SECRET_A + "0", SECRET_A + "\n"):
        with pytest.raises(ValidationError):
            await rotate_probe_secret(session, actor=ACTOR, clock=CLOCK, secret=bad)
    with pytest.raises(ValidationError):  # unchanged
        await rotate_probe_secret(session, actor=ACTOR, clock=CLOCK, secret=SECRET_A)
    assert (await rotate_probe_secret(session, actor=ACTOR, clock=CLOCK, secret=SECRET_B)).rev == 3


async def test_rotate_without_a_probe_is_not_found(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await rotate_probe_secret(session, actor=ACTOR, clock=CLOCK)


async def test_hidden_from_user_lists_and_counts(session: AsyncSession) -> None:
    await mk_user(session, "visible")
    await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    page = await users_domain.list_users(session, now=NOW)
    names = [row.username for row in page.items]
    assert names == ["visible"]
    counts = await users_domain.counts_summary(session, NOW)
    assert (counts["total"], counts["active"], counts["no_expiry"]) == (1, 1, 1)
    found = await users_domain.list_users(session, now=NOW, q="probe")
    assert found.items == []


async def test_system_user_cannot_be_edited_through_the_users_module(session: AsyncSession) -> None:
    from mtpanel.domain.errors import Forbidden

    user = await ensure_probe_user(session, actor=ACTOR, clock=CLOCK)
    with pytest.raises(Forbidden):
        await users_domain.rotate_secret(session, user.id, actor=ACTOR, clock=CLOCK)
    with pytest.raises(Forbidden):
        await users_domain.soft_delete_user(session, user.id, actor=ACTOR, clock=CLOCK)
    assert (await session.scalar(select(User.status).where(User.id == user.id))) == "active"
