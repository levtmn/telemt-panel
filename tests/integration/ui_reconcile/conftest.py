# ruff: noqa: F401  (imported fixtures are used by name)
"""Fixtures of the reconciliation screen tests: the ops harness plus 'observed node' builders."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select, update

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Node, NodeUserState, Setting, User
from mtpanel.domain.desired import NULL_LIMITS_HASH
from tests.integration.ui_ops.conftest import (
    XSS,
    Ui,
    World,
    assert_escaped,
    assert_no_active_content,
    audit_count,
    fast_argon2,
    forms_of,
    poll_ok,
    set_node,
    set_setting,
    set_summary,
    summary,
    text_of,
    ui,
    web_env,
    world,
)
from tests.unit.test_web_harness import WebEnv


async def observe_ready(
    env: WebEnv,
    node_id: int,
    *,
    unknown: list[str] | None = None,
    unknown_total: int | None = None,
    skip: tuple[str, ...] = (),
    overrides: dict[str, dict[str, Any]] | None = None,
) -> None:
    """Make ``node_id`` look observed: active, fresh poll, every user matching, fresh summary."""
    await poll_ok(env, node_id)
    now = env.clock.now()
    async with write_tx(env.sm) as s:
        rows = (await s.execute(select(User).where(User.is_system.is_(False)))).scalars().all()
        for user in rows:
            if user.username in skip:
                continue
            values: dict[str, Any] = {
                "obs_present": True,
                "obs_enabled": True,
                "obs_expires_at": user.expires_at,
                "obs_secret_fp": secret_fingerprint(user.secret),
                "obs_limits_hash": NULL_LIMITS_HASH,
                "obs_in_runtime": True,
                "obs_at": now - 60,
            }
            values.update((overrides or {}).get(user.username, {}))
            await s.execute(
                update(NodeUserState)
                .where(NodeUserState.node_id == node_id, NodeUserState.user_id == user.id)
                .values(**values)
            )
    names = unknown or []
    total = len(names) if unknown_total is None else unknown_total
    await set_summary(
        env,
        node_id,
        summary(
            env,
            age=60,
            counts={"unknown_user": total} if total else {},
            samples={"unknown_user": names} if names else {},
            unknown_users=total,
        ),
    )


async def node_row(env: WebEnv, node_id: int) -> dict[str, Any]:
    async with read_session(env.sm) as s:
        n = await s.get(Node, node_id)
        assert n is not None
        return {"mode": n.mode, "paused": n.sync_paused, "reason": n.sync_paused_reason}


async def setting_value(env: WebEnv, key: str) -> Any:
    async with read_session(env.sm) as s:
        raw = await s.scalar(select(Setting.value_json).where(Setting.key == key))
    return None if raw is None else json.loads(raw)


async def audit_actions(env: WebEnv) -> list[str]:
    async with read_session(env.sm) as s:
        return list(await s.scalars(select(AuditLog.action).order_by(AuditLog.id)))
