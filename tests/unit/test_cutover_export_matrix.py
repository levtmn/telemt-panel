"""The rollback file must hold what the panel pushes to a managed node (retest item 1).

Every user status the domain has, with and without a ``disabled_reason``, with every kind of expiry
(none, future, past, exactly now), against ``domain.desired.desired`` and against the access file
the panel renders for a managed node (``node_render.render_access_toml``). The only difference is
the hidden ``_probe`` user, which the rollback leaves out on purpose.
"""

from __future__ import annotations

import itertools
import tomllib
from collections.abc import Sequence

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.cutover.export_legacy import load_export, render_access_toml
from mtpanel.cutover.layout import replace_access_tables
from mtpanel.cutover.script import render_rollback_script
from mtpanel.db.engine import write_tx
from mtpanel.db.enums import DisabledReason, NodeStatus, UserStatus
from mtpanel.db.models import User
from mtpanel.domain.desired import Present, Snapshot, desired
from mtpanel.domain.node_render import AccessUser
from mtpanel.domain.node_render import render_access_toml as render_node_access
from mtpanel.timeutil import to_telemt_rfc3339
from tests.unit.test_cutover_support import LEGACY

NOW = 1_800_000_000
EXPIRIES: dict[str, int | None] = {
    "none": None,
    "future": NOW + 86_400,
    "past": NOW - 86_400,
    "now": NOW,
}
REASONS: tuple[str | None, ...] = (None, *(r.value for r in DisabledReason))


def _secret(n: int) -> str:
    return f"{n:032x}"


def _cases() -> list[tuple[str, str | None, str]]:
    return [
        (status.value, reason, expiry)
        for status, reason, expiry in itertools.product(UserStatus, REASONS, EXPIRIES)
    ]


def _row(n: int, status: str, reason: str | None, expires_at: int | None, **kw: object) -> User:
    return User(
        username=f"u{n}",
        display_name=f"u{n}",
        secret=_secret(n),
        status=status,
        disabled_reason=reason,
        expires_at=expires_at,
        is_system=False,
        notify_email=True,
        notify_telegram=True,
        rev=1,
        expiry_nonstandard=False,
        created_at=1,
        updated_at=1,
        deleted_at=5 if status == UserStatus.DELETED.value else None,
        **kw,  # type: ignore[arg-type]
    )


async def _export_tables(
    sessionmaker: async_sessionmaker[AsyncSession], rows: Sequence[User]
) -> dict[str, dict[str, object]]:
    async with write_tx(sessionmaker) as session:
        session.add_all(rows)
    async with sessionmaker() as session:
        data = await load_export(session, now=NOW)
    text = render_access_toml(data.users)
    return tomllib.loads(text)["access"]


async def test_the_rollback_file_matches_what_the_panel_pushes_to_a_managed_node(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    cases = _cases()
    rows = [_row(n, *case[:2], EXPIRIES[case[2]]) for n, case in enumerate(cases, start=1)]
    probe = _row(len(cases) + 1, "active", None, None)
    probe.username = "_probe"
    probe.is_system = True
    access = await _export_tables(sessionmaker, [*rows, probe])

    node_users = []
    for row in [*rows, probe]:
        state = desired(
            Snapshot(
                status=row.status,
                expires_at=row.expires_at,
                secret=row.secret,
                is_system=bool(row.is_system),
                node_status=NodeStatus.ACTIVE.value,
            ),
            NOW,
        )
        node_users.append(AccessUser(len(node_users) + 1, row.username, 1, state))
    pushed = tomllib.loads(render_node_access(node_users).text)["access"]

    # `_probe` is the one user the rollback file leaves out, on purpose
    assert "_probe" in pushed["users"]
    for table in ("users", "user_enabled", "user_expirations"):
        wanted = {k: v for k, v in pushed[table].items() if k != "_probe"}
        assert access[table] == wanted, table
    # the panel's per-user limit tables are not part of the rollback file
    assert set(access) == {"users", "user_enabled", "user_expirations"}


@pytest.mark.parametrize(("status", "reason", "expiry"), _cases())
async def test_every_status_reason_and_expiry(
    sessionmaker: async_sessionmaker[AsyncSession],
    status: str,
    reason: str | None,
    expiry: str,
) -> None:
    expires_at = EXPIRIES[expiry]
    access = await _export_tables(sessionmaker, [_row(1, status, reason, expires_at)])
    if status == UserStatus.DELETED.value:
        assert access["users"] == {}
        assert access["user_enabled"] == {}
        assert access["user_expirations"] == {}
        return
    assert access["users"] == {"u1": _secret(1)}
    wanted = desired(
        Snapshot(
            status=status,
            expires_at=expires_at,
            secret=_secret(1),
            is_system=False,
            node_status=NodeStatus.ACTIVE.value,
        ),
        NOW,
    )
    assert isinstance(wanted, Present)
    # `<name> = false` for every user the panel considers disabled, nothing for the others
    assert access["user_enabled"] == ({} if wanted.enabled else {"u1": False})
    if status == UserStatus.DISABLED.value:
        assert access["user_enabled"] == {"u1": False}  # also when not expired
    # an expiry is kept, also for disabled and expired users
    assert access["user_expirations"] == (
        {} if expires_at is None else {"u1": to_telemt_rfc3339(expires_at)}
    )


async def test_a_disabled_user_with_a_future_expiry_stays_disabled_in_the_merged_file(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """The whole path of the report: database -> export -> merge into the old file."""
    rows = [
        _row(1, "active", None, EXPIRIES["future"]),
        _row(2, "disabled", "admin", EXPIRIES["future"]),
        _row(3, "disabled", "payment_rejected", None),
        _row(4, "active", None, EXPIRIES["past"]),
        _row(5, "deleted", None, None),
    ]
    async with write_tx(sessionmaker) as session:
        session.add_all(rows)
    async with sessionmaker() as session:
        data = await load_export(session, now=NOW)
    access_text = render_access_toml(data.users)
    merged = replace_access_tables(LEGACY, access_text)
    table = tomllib.loads(merged)["access"]
    assert table["user_enabled"] == {"u2": False, "u3": False, "u4": False}
    assert set(table["users"]) == {"u1", "u2", "u3", "u4"}
    assert set(table["user_expirations"]) == {"u1", "u2", "u4"}

    rendered = render_rollback_script(
        node_name="node-a",
        legacy_toml=LEGACY,
        access_toml=access_text,
        generated_at=NOW,
    )
    assert (rendered.users, rendered.disabled, rendered.with_expiry) == (4, 3, 3)
    assert "USERS_DISABLED=" in rendered.text
