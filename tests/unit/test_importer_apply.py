"""apply_plan / run_sync / run_dry_run against a real (migrated) SQLite database."""

from __future__ import annotations

import json
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event, func, select
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from mtpanel.db.engine import (
    _install_listeners,
    make_sessionmaker,
    write_tx,
)
from mtpanel.db.models import (
    AuditLog,
    EntryPoint,
    Node,
    NodeUserState,
    Plan,
    SubscriptionPeriod,
    User,
)
from mtpanel.db.seed import IMPORT_PLAN_CODE
from mtpanel.domain import entry_points as entry_points_domain
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.entry_points import list_link_entry_points
from mtpanel.domain.errors import ValidationError
from mtpanel.importer import (
    Action,
    ImportApplyError,
    ImportOptions,
    ImportPlan,
    apply_plan,
    load_db_state,
    plan_import,
    run_dry_run,
    run_sync,
)
from mtpanel.importer import runner as runner_mod
from mtpanel.importer.apply import ApplyResult
from mtpanel.importer.linksfile import parse_links_text
from mtpanel.importer.plan import REVIEW_TAG, fixed_clock
from mtpanel.importer.verify import legacy_links
from mtpanel.links import build_links
from mtpanel.timeutil import FakeClock
from tests.unit.test_importer_support import (
    EDGE_CONFIG,
    EDGE_NODE,
    NOW,
    SECRET_A,
    SECRET_B,
    dump_tables,
    failing_on_call,
    generated_users,
    load_clean,
    load_main,
    load_text,
    options,
    settings,
    table_count,
    telemt_text,
)

Sm = async_sessionmaker[AsyncSession]

ALICE_EDGE_LINK = (
    "tg://proxy?server=8.8.8.8&port=443"
    "&secret=ee00112233445566778899aabbccddeeff612e6578616d706c652e636f6d"
)
ALICE_ALT_LINK = (
    "tg://proxy?server=8.8.4.4&port=8443"
    "&secret=ee00112233445566778899aabbccddeeff622e6578616d706c652e636f6d"
)


def _edge_legacy(tmp_path: Path, users: str | None = None) -> Any:
    body = users or telemt_text(
        {"alice": SECRET_A, "bob": SECRET_B},
        {"alice": "2026-06-30T20:59:00Z", "bob": "2026-07-31T20:59:00Z"},
    )
    return load_text(tmp_path, body, None, EDGE_CONFIG)


async def _users(sm: Sm) -> dict[str, User]:
    async with sm() as session:
        return {u.username: u for u in await session.scalars(select(User))}


async def _audit_actions(sm: Sm) -> list[str]:
    async with sm() as session:
        return list(await session.scalars(select(AuditLog.action).order_by(AuditLog.id)))


# --- a first sync --------------------------------------------------------------------------


async def test_sync_of_the_clean_fixture_writes_users_periods_and_audit(sessionmaker: Sm) -> None:
    result = await run_sync(sessionmaker, load_clean(), settings(), options())
    assert result.refused is None
    assert result.applied is not None
    assert (result.applied.created, result.applied.updated, result.applied.unchanged) == (6, 0, 0)
    assert result.applied.changed
    assert result.verification.status == "pending"  # no entry points registered yet
    assert result.exit_code == 0

    users = await _users(sessionmaker)
    assert sorted(users) == ["alice", "bob", "carol", "dave", "erin", "ivan"]
    alice = users["alice"]
    assert alice.secret == SECRET_A
    assert alice.expires_at == 1782853140  # 2026-06-30T20:59:00Z
    assert alice.expiry_nonstandard is False
    assert (alice.status, alice.disabled_reason, alice.rev) == ("active", None, 1)
    assert (alice.email, alice.notify_email) == ("alice@example.com", True)
    assert alice.notify_telegram is True  # the same default as a user created in the panel
    assert (alice.legacy_peak_ips, alice.legacy_peak_at) == (3, 1772359200)
    assert (alice.created_at, alice.updated_at) == (NOW, NOW)
    assert alice.is_system is False
    assert alice.display_name == "alice"

    assert users["carol"].expiry_nonstandard is True
    assert users["carol"].expires_at == 1778835600  # 2026-05-15T09:00:00Z, kept exactly
    assert (users["ivan"].status, users["ivan"].disabled_reason) == ("disabled", "admin")
    assert users["erin"].expiry_applied_at == users["erin"].expires_at  # expired before NOW
    assert users["alice"].expiry_applied_at is None
    dave = users["dave"]
    assert (dave.expires_at, dave.category) == (None, REVIEW_TAG)

    async with sessionmaker() as session:
        plans = {p.id: p.code for p in await session.scalars(select(Plan))}
        assert dave.plan_id is not None
        assert alice.plan_id is not None
        assert plans[dave.plan_id] == IMPORT_PLAN_CODE
        assert plans[alice.plan_id] == IMPORT_PLAN_CODE  # the default plan of users with expiry
        periods = list(await session.scalars(select(SubscriptionPeriod)))
        assert len(periods) == 6
        assert {p.source for p in periods} == {"import"}
        by_user = {p.user_id: p for p in periods}
        assert by_user[alice.id].new_expires_at == alice.expires_at
        assert by_user[alice.id].prev_expires_at is None
        assert by_user[alice.id].created_by == "cli"
        assert by_user[dave.id].new_expires_at is None

    actions = await _audit_actions(sessionmaker)
    assert actions.count("user.import") == 6
    assert actions[-1] == "import.legacy"
    assert len(actions) == 7


async def test_audit_rows_of_an_import_never_hold_a_secret(sessionmaker: Sm) -> None:
    await run_sync(sessionmaker, load_main(), settings(), options())
    async with sessionmaker() as session:
        rows = list(await session.scalars(select(AuditLog)))
    assert rows
    blob = "\n".join(f"{r.summary} {r.diff_json}" for r in rows).lower()
    for secret in (SECRET_A, SECRET_B, "abcdef0123456789abcdef0123456789"):
        assert secret not in blob
    assert "tg://" not in blob


async def test_a_new_user_gets_a_sync_row_for_every_live_node(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert await table_count(sessionmaker, "node_user_state") == 2  # 2 users x 1 node
    more = telemt_text(
        {"alice": SECRET_A, "bob": SECRET_B, "carol": "11111111111111111111111111111111"}
    )
    result = await run_sync(
        sessionmaker, _edge_legacy(tmp_path, more), settings(), options(**EDGE_NODE)
    )
    assert result.applied is not None
    assert (result.applied.created, result.applied.sync_rows_created) == (1, 1)
    async with sessionmaker() as session:
        states = list(await session.scalars(select(NodeUserState)))
    assert len(states) == 3
    assert {state.applied_rev for state in states} == {0}


async def test_sync_registers_the_node_and_entry_points_and_links_are_identical(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    legacy = _edge_legacy(tmp_path)
    result = await run_sync(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    assert result.refused is None, result.refused
    assert result.verification.status == "identical"
    assert result.verification.summary == "2 of 2 identical"
    assert result.applied is not None
    assert result.applied.node_created is True
    assert result.applied.entry_points_created == 2
    assert result.applied.sync_rows_created == 2

    async with sessionmaker() as session:
        node = (await session.scalars(select(Node))).one()
        assert (node.name, node.layout, node.mode, node.status) == (
            "edge",
            "legacy",
            "observe",
            "new",
        )
        assert (node.public_ipv4, node.awg_ip, node.tls_domain) == (
            "8.8.8.8",
            "10.66.0.10",
            "a.example.com",
        )
        entries = list(await session.scalars(select(EntryPoint).order_by(EntryPoint.sort_order)))
        assert [(e.host, e.port, e.tls_domain, e.kind) for e in entries] == [
            ("8.8.8.8", 443, "a.example.com", "direct"),
            ("8.8.4.4", 8443, "b.example.com", "direct"),
        ]
        assert [e.sort_order for e in entries] == [10, 20]
        assert all(e.node_id == node.id and e.in_links for e in entries)
        assert await session.scalar(select(func.count()).select_from(NodeUserState)) == 2

        # end to end: what the new panel hands out is what the old one did, byte for byte
        alice = (await session.scalars(select(User).where(User.username == "alice"))).one()
        links = build_links(alice.secret, await list_link_entry_points(session))
        assert [link.url for link in links] == [ALICE_EDGE_LINK, ALICE_ALT_LINK]
        assert [link.url for link in links] == legacy_links(alice.secret, legacy.config.links)

    actions = await _audit_actions(sessionmaker)
    assert "node.create" in actions
    assert actions.count("entry_point.create") == 2


async def test_sync_reuses_an_existing_node(sessionmaker: Sm, tmp_path: Path) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    again = await run_sync(
        sessionmaker,
        _edge_legacy(tmp_path),
        settings(),
        options(node_name="edge", node_ips=("8.8.8.8", "8.8.4.4")),  # no awg ip needed now
    )
    assert again.refused is None
    assert again.applied is not None
    assert again.applied.changed is False
    assert await table_count(sessionmaker, "nodes") == 1


# --- idempotency ---------------------------------------------------------------------------


async def test_a_second_sync_changes_nothing_at_all(sessionmaker: Sm, tmp_path: Path) -> None:
    legacy = _edge_legacy(tmp_path)
    first = await run_sync(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    assert first.applied is not None
    assert first.applied.changed
    before = await dump_tables(sessionmaker)

    later = replace(options(**EDGE_NODE), clock=FakeClock(NOW + 3600))
    second = await run_sync(sessionmaker, legacy, settings(), later)
    assert second.refused is None
    assert second.plan.counts() == {"create": 0, "update": 0, "unchanged": 2, "skip": 0}
    assert second.plan.pending_changes == 0
    assert second.applied is not None
    assert second.applied.changed is False
    assert (second.applied.created, second.applied.updated, second.applied.unchanged) == (0, 0, 2)
    # the whole content, including every updated_at, rev and the audit trail, is untouched
    assert await dump_tables(sessionmaker) == before


async def test_the_main_fixture_is_idempotent_too(sessionmaker: Sm) -> None:
    legacy = load_main()
    first = await run_sync(sessionmaker, legacy, settings(), options())
    assert first.applied is not None
    assert first.applied.created == 9
    assert first.plan.counts()["skip"] == 8
    assert first.exit_code == 1  # skipped users make automation look
    before = await dump_tables(sessionmaker)

    second = await run_sync(sessionmaker, legacy, settings(), options())
    assert second.plan.counts() == {"create": 0, "update": 0, "unchanged": 9, "skip": 8}
    assert second.applied is not None
    assert second.applied.changed is False
    assert await dump_tables(sessionmaker) == before


async def test_imported_rows_work_with_the_domain_layer(sessionmaker: Sm) -> None:
    """The rows the importer writes (odd expiries, upper-case secrets) are ordinary users."""
    from datetime import date

    from mtpanel.domain import users as users_domain

    await run_sync(sessionmaker, load_main(), settings(), options())
    clock = FakeClock(NOW)
    names = set(await _users(sessionmaker))
    async with write_tx(sessionmaker) as session:
        page = await users_domain.list_users(session, limit=100, now=NOW)
        assert {row.username for row in page.items} == names
        counts = await users_domain.counts_summary(session, NOW)
        assert counts["total"] == 9
        assert counts["no_expiry"] == 1  # dave
        users = {u.username: u for u in await session.scalars(select(User))}

        # a non-standard moment is normalised to 23:59 MSK by the explicit admin action
        carol = users["carol"]
        assert carol.expiry_nonstandard is True
        await users_domain.set_expiry(
            session, carol.id, actor="t", expires_on=date(2026, 9, 1), clock=clock
        )
        assert (carol.expiry_nonstandard, carol.rev) == (False, 2)

        # an upper-case secret can be rotated, and the new one is a normal lower-case secret
        judy = users["judy"]
        assert judy.secret == "ABCDEF0123456789ABCDEF0123456789"
        await users_domain.rotate_secret(session, judy.id, actor="t", clock=clock)
        assert judy.secret != "ABCDEF0123456789ABCDEF0123456789"
        assert judy.secret == judy.secret.lower()

        # a user without an expiry can be edited, disabled and deleted like any other
        await users_domain.update_user(
            session, users["dave"].id, actor="t", email="dave@example.com", clock=clock
        )
        await users_domain.set_status(
            session, users["olivia"].id, actor="t", status="disabled", clock=clock
        )
        await users_domain.soft_delete_user(session, users["frank"].id, actor="t", clock=clock)


async def test_skipped_users_are_never_written(sessionmaker: Sm) -> None:
    await run_sync(sessionmaker, load_main(), settings(), options())
    users = await _users(sessionmaker)
    for name in ("heidi", "Heidi", "grace", "ken", "bad name", "иван", "mallory", "niaj"):
        assert name not in users
    assert "alice" in users
    assert "olivia" in users


# --- later changes in the legacy files -----------------------------------------------------


async def test_legacy_changes_are_applied_by_the_next_sync(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    users = await _users(sessionmaker)
    alice_rev = users["alice"].rev

    new_secret = "ffeeddccbbaa99887766554433221100"
    changed = telemt_text(
        {"alice": new_secret, "bob": SECRET_B},
        {"alice": "2026-08-31T20:59:00Z", "bob": "2026-07-31T20:59:00Z"},
    )
    later = replace(options(**EDGE_NODE), clock=FakeClock(NOW + 60))
    result = await run_sync(sessionmaker, _edge_legacy(tmp_path, changed), settings(), later)
    assert result.refused is None
    assert result.plan.counts() == {"create": 0, "update": 1, "unchanged": 1, "skip": 0}
    assert result.plan.users[0].changes == ("secret", "expires_at")
    assert result.applied is not None
    assert result.applied.updated == 1

    users = await _users(sessionmaker)
    alice = users["alice"]
    assert alice.secret == new_secret
    assert alice.expires_at == 1788209940  # 2026-08-31T20:59:00Z
    assert alice.rev == alice_rev + 1
    assert alice.updated_at == NOW + 60
    assert users["bob"].updated_at == NOW  # untouched
    async with sessionmaker() as session:
        periods = list(
            await session.scalars(
                select(SubscriptionPeriod)
                .where(SubscriptionPeriod.user_id == alice.id)
                .order_by(SubscriptionPeriod.id)
            )
        )
        assert len(periods) == 2
        assert (periods[1].prev_expires_at, periods[1].new_expires_at) == (
            1782853140,
            alice.expires_at,
        )
        assert periods[1].source == "import"
        audit = list(
            await session.scalars(select(AuditLog).where(AuditLog.action == "user.import_update"))
        )
        assert len(audit) == 1
        assert "secret_fp" in (audit[0].diff_json or "")
        assert SECRET_A not in (audit[0].diff_json or "")
        assert new_secret not in (audit[0].diff_json or "")

    third = await run_sync(sessionmaker, _edge_legacy(tmp_path, changed), settings(), later)
    assert third.applied is not None
    assert third.applied.changed is False


async def test_panel_owned_fields_survive_a_sync(sessionmaker: Sm, tmp_path: Path) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    async with sessionmaker() as session:
        alice = (await session.scalars(select(User).where(User.username == "alice"))).one()
        alice.notes = "paid in cash"
        alice.category = "friends"
        alice.display_name = "Alice A."
        alice.devices_override = 4
        await session.commit()
    result = await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert result.applied is not None
    assert result.applied.changed is False
    alice = (await _users(sessionmaker))["alice"]
    assert (alice.notes, alice.category, alice.display_name) == (
        "paid in cash",
        "friends",
        "Alice A.",
    )
    assert alice.devices_override == 4


async def test_a_user_that_left_the_legacy_files_is_soft_deleted(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    only_alice = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    later = replace(options(**EDGE_NODE), clock=FakeClock(NOW + 60))
    result = await run_sync(sessionmaker, _edge_legacy(tmp_path, only_alice), settings(), later)
    assert result.refused is None
    assert result.applied is not None
    assert result.applied.deleted == 1
    users = await _users(sessionmaker)
    assert (users["bob"].status, users["bob"].deleted_at) == ("deleted", NOW + 60)
    assert users["alice"].status == "active"
    assert "user.delete" in await _audit_actions(sessionmaker)

    again = await run_sync(sessionmaker, _edge_legacy(tmp_path, only_alice), settings(), later)
    assert again.applied is not None
    assert again.applied.changed is False


async def test_a_user_created_in_the_panel_is_left_alone(sessionmaker: Sm, tmp_path: Path) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    async with sessionmaker() as session:
        template = (await session.scalars(select(User).where(User.username == "bob"))).one()
        session.add(
            User(
                username="native",
                display_name="native",
                status="active",
                plan_id=template.plan_id,
                secret="12121212121212121212121212121212",
                rev=1,
                created_at=NOW,
                updated_at=NOW,
            )
        )
        await session.commit()
    only_alice = telemt_text({"alice": SECRET_A, "bob": SECRET_B})
    result = await run_sync(
        sessionmaker, _edge_legacy(tmp_path, only_alice), settings(), options(**EDGE_NODE)
    )
    assert result.refused is None
    assert (await _users(sessionmaker))["native"].status == "active"


async def test_a_mass_deletion_is_refused_and_writes_nothing(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    telemt, _ = generated_users(40)
    await run_sync(
        sessionmaker, load_text(tmp_path, telemt, None, EDGE_CONFIG), settings(), options()
    )
    before = await dump_tables(sessionmaker)
    tiny = telemt_text({"user00000": f"{0:032x}"})
    result = await run_sync(
        sessionmaker, load_text(tmp_path, tiny, None, EDGE_CONFIG), settings(), options()
    )
    assert result.refused is not None
    assert result.plan.blockers
    assert result.applied is None
    assert await dump_tables(sessionmaker) == before


# --- refusals ------------------------------------------------------------------------------


async def test_a_sync_with_blockers_writes_nothing(sessionmaker: Sm, tmp_path: Path) -> None:
    body = "[access]\nuser_max_tcp_conns_global_each = 5\n" + telemt_text({"alice": SECRET_A})
    before = await dump_tables(sessionmaker)
    result = await run_sync(
        sessionmaker, load_text(tmp_path, body, None, EDGE_CONFIG), settings(), options()
    )
    assert result.refused == "the plan has blocking problems"
    assert result.applied is None
    assert result.exit_code == 1
    assert await dump_tables(sessionmaker) == before


async def test_a_sync_without_a_config_is_refused(sessionmaker: Sm, tmp_path: Path) -> None:
    legacy = load_text(tmp_path, telemt_text({"alice": SECRET_A}))
    before = await dump_tables(sessionmaker)
    result = await run_sync(sessionmaker, legacy, settings(), options())
    assert result.refused is not None
    assert "--config" in result.refused
    assert result.verification.status == "not_checked"
    assert await dump_tables(sessionmaker) == before


async def test_a_link_mismatch_refuses_the_sync(sessionmaker: Sm, tmp_path: Path) -> None:
    legacy = _edge_legacy(tmp_path)
    await run_sync(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    # somebody hand-edits an entry point: the TLS domain no longer matches the legacy link (an
    # entry point is identified by (host, port, tls_domain), so the plan would create the right
    # entry point for link 0 and the edited one is an extra that users would still get)
    async with sessionmaker() as session:
        entry = (
            await session.scalars(select(EntryPoint).where(EntryPoint.host == "8.8.8.8"))
        ).one()
        entry.tls_domain = "evil.example.com"
        await session.commit()
    before = await dump_tables(sessionmaker)
    changed = telemt_text(
        {"alice": SECRET_A, "bob": SECRET_B, "carol": "11111111111111111111111111111111"}
    )
    result = await run_sync(
        sessionmaker, _edge_legacy(tmp_path, changed), settings(), options(**EDGE_NODE)
    )
    assert result.verification.status == "mismatch"
    assert result.refused is not None
    assert "link verification" in result.refused
    assert result.exit_code == 1
    assert len(result.verification.extra_entry_points) == 1  # the edited one
    assert result.verification.mismatches == ()
    assert await dump_tables(sessionmaker) == before  # carol was not created


# --- atomicity -----------------------------------------------------------------------------


async def test_a_failure_half_way_rolls_everything_back(
    sessionmaker: Sm, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mtpanel.domain import audit

    before = await dump_tables(sessionmaker)
    boom = RuntimeError("disk on fire")
    # the 3rd audit row is written after the node, one user and its period exist
    monkeypatch.setattr(audit, "record", failing_on_call(audit.record, 3, boom))
    with pytest.raises(RuntimeError, match="disk on fire"):
        await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert await dump_tables(sessionmaker) == before
    assert await table_count(sessionmaker, "users") == 0
    assert await table_count(sessionmaker, "nodes") == 0


async def test_a_failing_entry_point_rolls_back_the_node_and_the_users(
    sessionmaker: Sm, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = await dump_tables(sessionmaker)
    error = ValidationError("Некорректный адрес", "host")
    monkeypatch.setattr(
        entry_points_domain,
        "create_entry_point",
        failing_on_call(entry_points_domain.create_entry_point, 2, error),
    )
    with pytest.raises(ImportApplyError, match=r"cannot register link #2: invalid host"):
        await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert await dump_tables(sessionmaker) == before  # not even the first entry point survived


async def test_the_post_check_failing_rolls_back(
    sessionmaker: Sm, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def does_nothing(session: AsyncSession, plan: ImportPlan, cfg: Any) -> ApplyResult:
        return ApplyResult(created=2)

    before = await dump_tables(sessionmaker)
    monkeypatch.setattr(runner_mod, "apply_plan", does_nothing)
    with pytest.raises(ImportApplyError, match="post-check failed"):
        await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert await dump_tables(sessionmaker) == before


# --- rev: bumped exactly when the nodes have to be told something ----------------------------

_BASE_META = {
    "alice": {
        "email": "alice@example.com",
        "notify": True,
        "max_active_ips": 3,
        "max_active_ips_at": "2026-03-01T10:00:00Z",
    }
}


def _rev_files(
    tmp_path: Path,
    *,
    secret: str = SECRET_A,
    expiry: str = "2026-06-30T20:59:00Z",
    enabled: bool = True,
    meta: dict[str, Any] | None = None,
) -> Any:
    import json

    body = telemt_text({"alice": secret}, {"alice": expiry})
    if not enabled:
        body += "[access.user_enabled]\nalice = false\n"
    (tmp_path / "meta.json").write_text(
        json.dumps({"users": meta if meta is not None else _BASE_META}), encoding="utf-8"
    )
    (tmp_path / "telemt.toml").write_text(body, encoding="utf-8")
    config = tmp_path / "config.toml"
    config.write_text(EDGE_CONFIG, encoding="utf-8")
    from mtpanel.importer import load_legacy

    return load_legacy(tmp_path / "telemt.toml", tmp_path / "meta.json", None, config)


_OTHER_SECRET = "ffeeddccbbaa99887766554433221100"
_REV_TABLE = [
    # (id, change of the legacy files, seconds passed, expected changes, rev bumped)
    ("secret", {"secret": _OTHER_SECRET}, 60, ("secret",), True),
    ("secret-case-only", {"secret": SECRET_A.upper()}, 60, ("secret",), True),
    ("expiry-later", {"expiry": "2026-07-31T20:59:00Z"}, 60, ("expires_at",), True),
    (
        "expiry-odd-moment",
        {"expiry": "2026-06-30T09:00:00Z"},
        60,
        ("expires_at", "expiry_nonstandard"),
        True,
    ),
    (
        "expiry-into-the-past",
        {"expiry": "2025-12-01T20:59:00Z"},
        60,
        ("expires_at", "expiry_applied_at"),
        True,
    ),
    ("expired-with-time", {}, 200 * 86400, ("expiry_applied_at",), True),
    ("disabled", {"enabled": False}, 60, ("status",), True),
    (
        "email",
        {"meta": {"alice": {**_BASE_META["alice"], "email": "new@example.com"}}},
        60,
        ("email",),
        False,
    ),
    (
        "notify",
        {"meta": {"alice": {**_BASE_META["alice"], "notify": False}}},
        60,
        ("notify_email",),
        False,
    ),
    (
        "peak",
        {"meta": {"alice": {**_BASE_META["alice"], "max_active_ips": 9}}},
        60,
        ("legacy_peak_ips",),
        False,
    ),
]


@pytest.mark.parametrize(
    ("change", "elapsed", "expected", "bumped"),
    [row[1:] for row in _REV_TABLE],
    ids=[row[0] for row in _REV_TABLE],
)
async def test_rev_moves_only_when_the_nodes_have_to_be_told_something(
    sessionmaker: Sm,
    tmp_path: Path,
    change: dict[str, Any],
    elapsed: int,
    expected: tuple[str, ...],
    bumped: bool,
) -> None:
    await run_sync(sessionmaker, _rev_files(tmp_path), settings(), options(**EDGE_NODE))
    before = (await _users(sessionmaker))["alice"]
    rev0, updated0 = before.rev, before.updated_at
    assert (rev0, before.expiry_applied_at) == (1, None)

    later = replace(options(**EDGE_NODE), clock=FakeClock(NOW + elapsed))
    result = await run_sync(sessionmaker, _rev_files(tmp_path, **change), settings(), later)
    assert result.refused is None
    assert result.plan.users[0].changes == expected
    after = (await _users(sessionmaker))["alice"]
    assert after.rev == rev0 + (1 if bumped else 0)
    assert after.updated_at == NOW + elapsed  # the row was touched in any case
    assert updated0 == NOW
    # everything the table does not mention stayed as it was
    unchanged = {"username", "display_name", "plan_id", "created_at", "category", "notes"}
    assert {name: getattr(after, name) for name in unchanged} == {
        name: getattr(before, name) for name in unchanged
    }
    # the sync rows of the nodes are not touched here (only the reconciler moves applied_rev)
    async with sessionmaker() as session:
        states = list(await session.scalars(select(NodeUserState)))
    assert {state.applied_rev for state in states} == {0}


async def test_a_user_who_expires_between_two_syncs_is_marked_cut_and_made_dirty(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    """Design 7.4 sets the cut marker and bumps ``rev`` together; the importer must too."""
    await run_sync(sessionmaker, _rev_files(tmp_path), settings(), options(**EDGE_NODE))
    first = (await _users(sessionmaker))["alice"]
    assert (first.rev, first.expiry_applied_at) == (1, None)
    expiry = first.expires_at
    assert expiry is not None
    after_expiry = replace(options(**EDGE_NODE), clock=FakeClock(expiry + 30))
    result = await run_sync(sessionmaker, _rev_files(tmp_path), settings(), after_expiry)
    assert result.plan.users[0].changes == ("expiry_applied_at",)
    second = (await _users(sessionmaker))["alice"]
    assert (second.rev, second.expiry_applied_at) == (2, expiry)
    again = await run_sync(sessionmaker, _rev_files(tmp_path), settings(), after_expiry)
    assert again.applied is not None
    assert again.applied.changed is False
    assert (await _users(sessionmaker))["alice"].rev == 2  # and only once


async def test_the_post_check_recomputes_the_links_from_the_rows_it_really_wrote(
    sessionmaker: Sm, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plan models the entry points; the check after the write looks at the real rows."""
    original = entry_points_domain.create_entry_point

    async def sloppy(session: AsyncSession, **kwargs: Any) -> Any:
        kwargs["tls_domain"] = "drifted.example.com"  # the stored row differs from the plan
        return await original(session, **kwargs)

    before = await dump_tables(sessionmaker)
    monkeypatch.setattr(entry_points_domain, "create_entry_point", sloppy)
    # the rows differ from the plan in (host, port, tls_domain), i.e. in identity: the re-plan
    # after the write still has entry points to create
    with pytest.raises(ImportApplyError, match=r"post-check failed: .* would still be made"):
        await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert await dump_tables(sessionmaker) == before  # users, node and entry points all rolled back
    assert await table_count(sessionmaker, "entry_points") == 0


async def test_the_post_check_message_names_no_secret(
    sessionmaker: Sm, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = entry_points_domain.create_entry_point

    async def sloppy(session: AsyncSession, **kwargs: Any) -> Any:
        kwargs["port"] = 4444
        return await original(session, **kwargs)

    monkeypatch.setattr(entry_points_domain, "create_entry_point", sloppy)
    with pytest.raises(ImportApplyError) as info:
        await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert SECRET_A not in str(info.value)
    assert SECRET_B not in str(info.value)


async def test_a_database_error_rolls_back(
    sessionmaker: Sm, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = await dump_tables(sessionmaker)

    async def broken(*args: Any, **kwargs: Any) -> int:
        raise OperationalError("INSERT", {}, Exception("database is locked"))

    monkeypatch.setattr(nodes_domain, "ensure_node_user_states", broken)
    with pytest.raises(ImportApplyError, match="database error"):
        await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert await dump_tables(sessionmaker) == before


async def _bogus_status_plan(sm: Sm, legacy: Any, **changes: Any) -> ImportPlan:
    """A plan whose first create/update item makes the database refuse it (CHECK constraint)."""
    async with sm() as session:
        plan = plan_import(legacy, await load_db_state(session), settings(), options(**changes))
    users = list(plan.users)
    index = next(i for i, item in enumerate(users) if item.target is not None)
    target = users[index].target
    assert target is not None
    users[index] = replace(users[index], target=replace(target, status="bogus"))
    return replace(plan, users=tuple(users))


@pytest.mark.parametrize("phase", ["create", "update"])
async def test_a_database_refusal_is_reported_without_the_statement_parameters(
    sessionmaker: Sm, tmp_path: Path, phase: str
) -> None:
    """SQLAlchemy quotes ``[parameters: (..., '<secret>', ...)]`` in the message of a DB error."""
    first = telemt_text({"alice": SECRET_A}, {"alice": "2026-06-30T20:59:00Z"})
    if phase == "update":
        await run_sync(sessionmaker, _edge_legacy(tmp_path, first), settings(), options())
        disabled = telemt_text({"alice": SECRET_B}, {"alice": "2026-06-30T20:59:00Z"})
        legacy = _edge_legacy(tmp_path, disabled + "[access.user_enabled]\nalice = false\n")
    else:
        legacy = _edge_legacy(tmp_path, first)
    plan = await _bogus_status_plan(sessionmaker, legacy)
    assert plan.counts()[phase] == 1
    before = await dump_tables(sessionmaker)
    with pytest.raises(ImportApplyError) as caught:
        async with write_tx(sessionmaker) as session:
            await apply_plan(session, plan, settings())
    text = str(caught.value)
    assert "IntegrityError" in text
    assert "ck_users_status" in text  # SQLite names the constraint, never the value
    assert SECRET_A not in text
    assert SECRET_B not in text
    assert "parameters" not in text
    assert "INSERT" not in text
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__  # the original error is not printed with it
    assert await dump_tables(sessionmaker) == before  # the transaction rolled back


async def test_a_sync_with_hostile_meta_values_succeeds_like_its_dry_run(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    """Whatever the dry-run accepts, the sync can store (it used to die with an OverflowError)."""
    meta = json.dumps(
        {
            "users": {
                "alice": {
                    "email": "al\ud800ice@example.com",
                    "notify": True,
                    "max_active_ips": 10**30,
                    "max_active_ips_at": "2026-01-01T00:00:00Z",
                    "display_name": "A\ud800lice",
                    "category": "\ud800",
                    "notes": "n\udfffote",
                },
                "bob": {"max_active_ips": 2**63, "max_active_ips_at": "9999-12-31T23:59:59Z"},
            }
        }
    )
    body = telemt_text(
        {"alice": SECRET_A, "bob": SECRET_B},
        {"alice": "2026-06-30T20:59:00Z", "bob": "2026-07-31T20:59:00Z"},
    )
    legacy = load_text(tmp_path, body, meta, EDGE_CONFIG)
    dry = await run_dry_run(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    assert dry.plan.counts() == {"create": 2, "update": 0, "unchanged": 0, "skip": 0}
    done = await run_sync(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    assert done.refused is None
    assert done.applied is not None
    assert done.applied.created == 2
    users = await _users(sessionmaker)
    alice, bob = users["alice"], users["bob"]
    assert (alice.email, alice.display_name, alice.category, alice.notes) == (
        "alice@example.com",
        "Alice",
        None,
        "note",
    )
    assert alice.legacy_peak_ips is None  # out of range: a warning, not a stored value
    assert bob.legacy_peak_ips is None
    assert bob.legacy_peak_at == 253402300799  # 9999-12-31T23:59:59Z fits an INTEGER
    warnings = [w for item in done.plan.users for w in item.warnings]
    assert any("max_active_ips is larger than" in w for w in warnings)
    again = await run_sync(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    assert again.applied is not None
    assert again.applied.changed is False


async def test_apply_plan_refuses_a_plan_with_blockers(sessionmaker: Sm, tmp_path: Path) -> None:
    legacy = load_text(
        tmp_path, "[access]\nuser_max_unique_ips_global_each = 2\n" + telemt_text({"a": SECRET_A})
    )
    async with sessionmaker() as session:
        plan = plan_import(legacy, await load_db_state(session), settings(), options())
        assert plan.blockers
        with pytest.raises(ImportApplyError, match="blockers"):
            await apply_plan(session, plan, settings())
    assert await table_count(sessionmaker, "users") == 0


async def test_a_stale_plan_is_detected(sessionmaker: Sm, tmp_path: Path) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    changed = telemt_text(
        {"alice": "ffeeddccbbaa99887766554433221100", "bob": SECRET_B},
        {"alice": "2026-06-30T20:59:00Z", "bob": "2026-07-31T20:59:00Z"},
    )
    legacy = _edge_legacy(tmp_path, changed)
    async with sessionmaker() as session:
        plan = plan_import(legacy, await load_db_state(session), settings(), options(**EDGE_NODE))
    assert plan.counts()["update"] == 1
    async with sessionmaker() as session:  # alice is renamed behind the plan's back
        alice = (await session.scalars(select(User).where(User.username == "alice"))).one()
        alice.username = "alice2"
        await session.commit()
    async with sessionmaker() as session:
        with pytest.raises(ImportApplyError, match="changed or vanished"):
            await apply_plan(session, plan, settings())


async def test_an_inactive_plan_cannot_be_applied(sessionmaker: Sm, tmp_path: Path) -> None:
    from mtpanel.db.models import Plan as PlanRow

    async with sessionmaker() as session:
        session.add(
            PlanRow(
                code="paid-1",
                name="Paid",
                kind="paid",
                price_minor=100,
                is_active=True,
                bot_visible=False,
                sort_order=0,
                created_at=NOW,
                updated_at=NOW,
            )
        )
        await session.commit()
    legacy = _edge_legacy(tmp_path)
    async with sessionmaker() as session:
        plan = plan_import(
            legacy,
            await load_db_state(session),
            settings(),
            options(plan_code="paid-1", **EDGE_NODE),
        )
    async with sessionmaker() as session:
        row = (await session.scalars(select(PlanRow).where(PlanRow.code == "paid-1"))).one()
        row.is_active = False
        await session.commit()
    async with sessionmaker() as session:
        with pytest.raises(ImportApplyError, match="does not exist or is not active"):
            await apply_plan(session, plan, settings())


# --- dry run -------------------------------------------------------------------------------


def _recorded_statements(engine: AsyncEngine) -> list[str]:
    statements: list[str] = []

    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def _record(conn: Any, cursor: Any, statement: str, *rest: Any) -> None:
        statements.append(statement.strip().upper())

    return statements


async def test_a_dry_run_never_opens_a_write_transaction(
    engine: AsyncEngine, sessionmaker: Sm, tmp_path: Path
) -> None:
    statements = _recorded_statements(engine)
    before = await dump_tables(sessionmaker)
    statements.clear()
    result = await run_dry_run(
        sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE)
    )
    assert result.mode == "dry-run"
    assert result.applied is None
    assert result.plan.counts()["create"] == 2
    assert statements, "the dry run read nothing"
    assert not any(s.startswith("BEGIN IMMEDIATE") for s in statements)
    write_verbs = ("INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "DROP", "ALTER")
    assert not [s for s in statements if s.startswith(write_verbs)]
    assert "PRAGMA QUERY_ONLY = ON" in statements
    assert await dump_tables(sessionmaker) == before


async def test_a_dry_run_works_on_a_database_opened_read_only(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    url = URL.create(
        "sqlite+aiosqlite", database=f"file:{migrated_db_path}?mode=ro", query={"uri": "true"}
    )
    ro_engine = create_async_engine(url, connect_args={"isolation_level": None})
    _install_listeners(ro_engine.sync_engine, foreign_keys=True)
    ro = make_sessionmaker(ro_engine)
    try:
        result = await run_dry_run(ro, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
        assert result.plan.counts()["create"] == 2
        assert result.verification.status == "identical"
        # the engine really is read-only: a sync cannot write through it
        with pytest.raises(ImportApplyError, match=r"OperationalError.*readonly"):
            await run_sync(ro, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    finally:
        await ro_engine.dispose()


async def test_a_dry_run_leaves_the_database_byte_for_byte_alone(
    sessionmaker: Sm, engine: AsyncEngine, migrated_db_path: Path, tmp_path: Path
) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    changed = telemt_text({"alice": "ffeeddccbbaa99887766554433221100"})
    before = await dump_tables(sessionmaker)
    result = await run_dry_run(
        sessionmaker, _edge_legacy(tmp_path, changed), settings(), options(**EDGE_NODE)
    )
    assert result.plan.counts()["update"] == 1
    assert result.plan.deletions
    assert await dump_tables(sessionmaker) == before


async def test_a_dry_run_and_a_sync_agree_on_the_plan(sessionmaker: Sm, tmp_path: Path) -> None:
    legacy = _edge_legacy(tmp_path)
    dry = await run_dry_run(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    sync = await run_sync(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    assert dry.plan.counts() == sync.plan.counts()
    assert dry.verification == sync.verification
    assert dry.exit_code == sync.exit_code == 0
    assert sync.applied is not None
    assert sync.applied.created == dry.plan.counts()["create"]


async def test_a_dry_run_does_not_create_the_import_plan(sessionmaker: Sm, tmp_path: Path) -> None:
    async with sessionmaker() as session:
        had = await session.scalar(select(func.count()).select_from(Plan))
    await run_dry_run(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    async with sessionmaker() as session:
        assert await session.scalar(select(func.count()).select_from(Plan)) == had


# --- result objects ------------------------------------------------------------------------


def test_apply_result_changed_flag() -> None:
    assert ApplyResult().changed is False
    assert ApplyResult(created=1).changed is True
    assert ApplyResult(updated=1).changed is True
    assert ApplyResult(deleted=1).changed is True
    assert ApplyResult(entry_points_created=1).changed is True
    assert ApplyResult(node_created=True).changed is True
    assert ApplyResult(unchanged=5, skipped=3, sync_rows_created=9).changed is False


async def test_the_plan_stays_frozen_and_options_are_not_mutated(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    opts: ImportOptions = options(**EDGE_NODE)
    result = await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), opts)
    assert result.plan.options is opts
    assert result.plan.now == NOW
    assert fixed_clock(NOW).now() == NOW
    assert all(i.action in (Action.CREATE, Action.SKIP) for i in result.plan.users)


# --- performance ---------------------------------------------------------------------------

# The limits below are on the CPU time of this process, not wall time: a busy machine must not
# fail a performance test.


async def test_a_thousand_users_are_imported_in_under_five_seconds(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    telemt, meta = generated_users(1000)
    parse_started = time.process_time()
    legacy = load_text(tmp_path, telemt, meta, EDGE_CONFIG)
    assert time.process_time() - parse_started < 5.0
    assert len(legacy.users) == 1000

    started = time.process_time()
    result = await run_sync(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    elapsed = time.process_time() - started
    assert result.applied is not None
    assert result.applied.created == 1000
    assert result.verification.summary == "1000 of 1000 identical"
    assert elapsed < 5.0, f"importing 1000 users took {elapsed:.1f}s"
    assert await table_count(sessionmaker, "users") == 1000
    assert await table_count(sessionmaker, "subscription_periods") == 1000
    assert await table_count(sessionmaker, "node_user_state") == 1000

    started = time.process_time()
    again = await run_sync(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    assert time.process_time() - started < 5.0
    assert again.applied is not None
    assert again.applied.changed is False
    assert again.plan.counts()["unchanged"] == 1000


async def test_a_thousand_users_dry_run_is_fast(sessionmaker: Sm, tmp_path: Path) -> None:
    telemt, meta = generated_users(1000)
    legacy = load_text(tmp_path, telemt, meta, EDGE_CONFIG)
    started = time.process_time()
    result = await run_dry_run(sessionmaker, legacy, settings(), options(**EDGE_NODE))
    assert time.process_time() - started < 5.0
    assert result.plan.counts()["create"] == 1000


# --- more update paths ---------------------------------------------------------------------


async def test_removing_an_expiry_in_legacy_tags_the_user_for_review(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    no_expiry_for_bob = telemt_text(
        {"alice": SECRET_A, "bob": SECRET_B}, {"alice": "2026-06-30T20:59:00Z"}
    )
    later = replace(options(**EDGE_NODE), clock=FakeClock(NOW + 60))
    result = await run_sync(
        sessionmaker, _edge_legacy(tmp_path, no_expiry_for_bob), settings(), later
    )
    assert result.refused is None
    assert result.plan.users[1].changes == ("expires_at", "review_tag")
    bob = (await _users(sessionmaker))["bob"]
    assert (bob.expires_at, bob.category) == (None, REVIEW_TAG)
    async with sessionmaker() as session:
        last = (
            await session.scalars(
                select(SubscriptionPeriod)
                .where(SubscriptionPeriod.user_id == bob.id)
                .order_by(SubscriptionPeriod.id.desc())
            )
        ).first()
        assert last is not None
        assert (last.prev_expires_at, last.new_expires_at) == (1785531540, None)
    again = await run_sync(
        sessionmaker, _edge_legacy(tmp_path, no_expiry_for_bob), settings(), later
    )
    assert again.applied is not None
    assert again.applied.changed is False


async def test_a_user_disabled_in_legacy_is_disabled_by_the_next_sync(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    before = (await _users(sessionmaker))["alice"]
    body = (
        telemt_text(
            {"alice": SECRET_A, "bob": SECRET_B},
            {"alice": "2026-06-30T20:59:00Z", "bob": "2026-07-31T20:59:00Z"},
        )
        + "[access.user_enabled]\nalice = false\n"
    )
    later = replace(options(**EDGE_NODE), clock=FakeClock(NOW + 60))
    result = await run_sync(sessionmaker, _edge_legacy(tmp_path, body), settings(), later)
    assert result.plan.users[0].changes == ("status",)
    alice = (await _users(sessionmaker))["alice"]
    assert (alice.status, alice.disabled_reason) == ("disabled", "admin")
    assert alice.rev == before.rev + 1
    async with sessionmaker() as session:
        periods = await session.scalar(
            select(func.count())
            .select_from(SubscriptionPeriod)
            .where(SubscriptionPeriod.user_id == alice.id)
        )
    assert periods == 1  # a status change is not a subscription period


def test_a_secret_with_a_malformed_value_in_the_database_is_still_fingerprinted() -> None:
    from mtpanel.importer.apply import _fingerprint

    assert _fingerprint(SECRET_A) == _fingerprint(SECRET_A.upper())
    odd = _fingerprint("not-a-secret")
    assert odd
    assert "not-a-secret" not in odd


# --- failures while registering the node and the entry points ------------------------------


async def test_a_node_whose_awg_address_is_taken_is_a_blocker_before_anything_is_written(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    from mtpanel.domain.nodes import create_node

    async with sessionmaker() as session:
        await create_node(
            session,
            actor="cli",
            name="other",
            public_ipv4="1.1.1.1",
            awg_ip="10.66.0.10",
            tls_domain="x.example.com",
            settings=settings(),
        )
        await session.commit()
    before = await dump_tables(sessionmaker)
    result = await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert result.refused == "the plan has blocking problems"
    assert result.plan.blockers == ("--node-awg-ip 10.66.0.10 is already used by node other",)
    assert await dump_tables(sessionmaker) == before


async def test_the_domain_refusing_the_node_rolls_everything_back(
    sessionmaker: Sm, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mtpanel.domain.errors import Conflict

    async def refuse(*args: Any, **kwargs: Any) -> Any:
        raise Conflict("Нода с таким именем уже есть", "name")

    monkeypatch.setattr(nodes_domain, "create_node", refuse)
    before = await dump_tables(sessionmaker)
    with pytest.raises(ImportApplyError, match=r"cannot register node 'edge': invalid name"):
        await run_sync(sessionmaker, _edge_legacy(tmp_path), settings(), options(**EDGE_NODE))
    assert await dump_tables(sessionmaker) == before


async def test_a_plan_with_an_incomplete_node_or_entry_point_cannot_be_applied(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    from mtpanel.importer.plan import EntryPointItem, NodeItem

    async with sessionmaker() as session:
        plan = plan_import(
            _edge_legacy(tmp_path), await load_db_state(session), settings(), options()
        )
        half_node = replace(plan, node=NodeItem("edge", "create", public_ipv4="8.8.8.8"))
        with pytest.raises(ImportApplyError, match="not enough data to register it"):
            await apply_plan(session, half_node, settings())
        orphan = EntryPointItem(
            0, "x", "create", host="8.8.8.8", port=443, tls_domain="a.example.com", sort_order=10
        )
        with pytest.raises(ImportApplyError, match=r"link #1: no node to attach it to"):
            await apply_plan(session, replace(plan, entry_points=(orphan,)), settings())
        await session.rollback()
    assert await table_count(sessionmaker, "users") == 0


async def test_a_plan_naming_an_unknown_plan_cannot_be_applied(
    sessionmaker: Sm, tmp_path: Path
) -> None:
    from mtpanel.importer.plan import DbPlan, DbState

    legacy = _edge_legacy(tmp_path)
    state = DbState(plans={"ghost": DbPlan(99, "ghost", True)})
    plan = plan_import(legacy, state, settings(), options(plan_code="ghost", **EDGE_NODE))
    assert plan.blockers == ()
    async with sessionmaker() as session:
        with pytest.raises(ImportApplyError, match="plan 'ghost' does not exist or is not active"):
            await apply_plan(session, plan, settings())
        await session.rollback()


async def test_sync_into_a_node_that_has_only_mirrors(sessionmaker: Sm, tmp_path: Path) -> None:
    """A node reachable only through fronts imports cleanly; the entry points and the link check
    are asserted (one front exists already and is updated, one is new)."""
    async with write_tx(sessionmaker) as s:
        node = await nodes_domain.create_node(
            s,
            actor="cli",
            name="mirrors-only",
            public_ipv4="8.8.4.4",
            awg_ip="10.66.0.15",
            tls_domain="www.example.com",
            settings=settings(),
            clock=FakeClock(NOW),
        )
        await entry_points_domain.create_entry_point(
            s,
            actor="cli",
            node_id=node.id,
            kind="mirror",
            label="Фронт",
            host="front.example.net",
            tls_domain="www.example.com",
            mirror_source_ip="10.66.0.99",
            backend_host="10.66.0.15",
            backend_port=8444,
            sort_order=10,
            settings=settings(),
            clock=FakeClock(NOW),
        )
    links = parse_links_text(
        """
[[links]]
label = "Front 1"
host = "front.example.net"
tls_domain = "www.example.com"
node = "mirrors-only"
kind = "mirror"
mirror_source_ip = "10.66.0.99"
backend_host = "10.66.0.15"
backend_port = 8444

[[links]]
label = "Front 2"
host = "198.51.100.21"
port = 8443
tls_domain = "alt.example.com"
node = "mirrors-only"
kind = "mirror"
mirror_source_ip = "203.0.113.31"
"""
    )
    assert links.ok, links.problems
    result = await run_sync(
        sessionmaker,
        _edge_legacy(tmp_path),
        settings(),
        options(links_file=links),
    )

    assert result.refused is None
    assert result.applied is not None
    assert result.applied.created == 2
    assert result.link_applied is not None
    assert (result.link_applied.created, result.link_applied.updated) == (1, 1)
    assert result.verification.status == "identical"
    assert result.verification.differences == ()
    assert result.exit_code == 0
    assert await table_count(sessionmaker, "nodes") == 1
    async with sessionmaker() as session:
        rows = list(await session.scalars(select(EntryPoint).order_by(EntryPoint.sort_order)))
        links_now = await list_link_entry_points(session)
    assert [
        (r.kind, r.label, r.host, r.port, r.tls_domain, r.mirror_source_ip, r.backend_host)
        for r in rows
    ] == [
        (
            "mirror",
            "Front 1",
            "front.example.net",
            443,
            "www.example.com",
            "10.66.0.99",
            "10.66.0.15",
        ),
        ("mirror", "Front 2", "198.51.100.21", 8443, "alt.example.com", "203.0.113.31", None),
    ]
    assert [(e.host, e.port) for e in links_now] == [
        ("front.example.net", 443),
        ("198.51.100.21", 8443),
    ]
    # the links alice gets are exactly the file's links, in the file's order
    assert [link.url for link in build_links(SECRET_A, links_now)] == [
        "tg://proxy?server=front.example.net&port=443&secret=ee"
        + SECRET_A
        + b"www.example.com".hex(),
        "tg://proxy?server=198.51.100.21&port=8443&secret=ee" + SECRET_A + b"alt.example.com".hex(),
    ]
