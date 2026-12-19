"""Builders for the ``test_node_mode*`` / ``test_reconcile_ops*`` / ``test_probe_user*`` tests.

Rows are inserted directly so every column the gate looks at can be set exactly. Secrets are
obviously fake.
"""

from __future__ import annotations

import itertools
import json
from typing import Any

from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.models import Node, NodeUserState, Setting, User
from mtpanel.domain.desired import NULL_LIMITS_HASH, SYSTEM_LIMITS, limits_hash

_SEQ = itertools.count(1)

NOW = 1_800_000_000
ACTOR = "admin:1"
SECRET_A = "00112233445566778899aabbccddeeff"
SECRET_B = "ffeeddccbbaa99887766554433221100"
SYSTEM_LIMITS_HASH = limits_hash(SYSTEM_LIMITS)


def secret_of(index: int) -> str:
    return f"{index:032x}"


async def mk_node(
    session: AsyncSession,
    name: str = "n1",
    *,
    mode: str = "observe",
    status: str = "active",
    **kw: Any,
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
    for key, value in kw.items():
        setattr(node, key, value)
    session.add(node)
    await session.flush()
    return node


async def mk_user(
    session: AsyncSession,
    name: str,
    *,
    status: str = "active",
    expires_at: int | None = None,
    rev: int = 1,
    secret: str | None = None,
    is_system: bool = False,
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
    session.add(user)
    await session.flush()
    return user


async def mk_state(
    session: AsyncSession,
    node: Node,
    user: User,
    *,
    obs: str | None = "match",
    obs_at: int | None = NOW,
    applied_rev: int = 0,
    **kw: Any,
) -> NodeUserState:
    """A state row. ``obs``: ``match`` (the node holds exactly what the panel wants), ``absent``,
    ``unknown`` (never observed), ``enabled_but_expired`` (still enabled), ``limited`` (extra
    limits), ``bad_secret``, ``bad_expiry`` or ``disabled``."""
    values: dict[str, Any] = {"node_id": node.id, "user_id": user.id, "applied_rev": applied_rev}
    limits = SYSTEM_LIMITS_HASH if user.is_system else NULL_LIMITS_HASH
    if obs == "unknown":
        pass
    elif obs == "absent":
        values.update(obs_present=False, obs_at=obs_at)
    else:
        enabled = user.status == "active" and (user.expires_at is None or user.expires_at > NOW)
        values.update(
            obs_present=True,
            obs_enabled=enabled,
            obs_expires_at=user.expires_at,
            obs_secret_fp=secret_fingerprint(user.secret),
            obs_limits_hash=limits,
            obs_in_runtime=True,
            obs_at=obs_at,
        )
        if obs == "enabled_but_expired":
            values["obs_enabled"] = True
        elif obs == "limited":
            values["obs_limits_hash"] = "ab" * 32
        elif obs == "bad_secret":
            values["obs_secret_fp"] = secret_fingerprint(SECRET_B)
        elif obs == "bad_expiry":
            values["obs_expires_at"] = (user.expires_at or NOW) + 86_400
        elif obs == "disabled":
            values["obs_enabled"] = False
    values.update(kw)
    row = NodeUserState(**values)
    session.add(row)
    await session.flush()
    return row


async def put_setting(session: AsyncSession, key: str, value: object) -> None:
    stmt = sqlite_insert(Setting).values(
        key=key,
        value_json=json.dumps(value),
        value_enc=None,
        updated_at=NOW,
        updated_by="test",
    )
    await session.execute(
        stmt.on_conflict_do_update(
            index_elements=[Setting.key], set_={"value_json": stmt.excluded.value_json}
        )
    )


async def put_summary(
    session: AsyncSession,
    node: Node,
    *,
    at: int | None = NOW,
    unknown: tuple[str, ...] = (),
    unknown_total: int | None = None,
) -> None:
    counts = dict.fromkeys(
        (
            "expire_disable",
            "probe_create",
            "limits_clear",
            "missing_user",
            "unknown_user",
            "secret_mismatch",
            "expiry_mismatch",
            "enabled_mismatch",
        ),
        0,
    )
    total = len(unknown) if unknown_total is None else unknown_total
    counts["unknown_user"] = total
    samples = {"unknown_user": list(unknown)} if unknown else {}
    await put_setting(
        session,
        f"observe.node.{node.id}",
        {"at": at, "counts": counts, "samples": samples, "unknown_users": total},
    )


async def standard_node(
    session: AsyncSession,
    *,
    users: int = 3,
    with_probe: bool = False,
    mode: str = "observe",
    **node_kw: Any,
) -> tuple[Node, list[User]]:
    """A node with ``users`` matching users, a fresh summary and (optionally) a matching _probe."""
    node = await mk_node(session, "alpha", mode=mode, **node_kw)
    made: list[User] = []
    for i in range(users):
        user = await mk_user(session, f"user{i}", expires_at=NOW + 86_400 * 30)
        await mk_state(session, node, user)
        made.append(user)
    if with_probe:
        probe = await mk_user(session, "_probe", is_system=True)
        await mk_state(session, node, probe)
        made.append(probe)
    await put_summary(session, node)
    return node, made
