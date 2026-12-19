# ruff: noqa: PT018, E501  (compound asserts keep the failing operand readable; divider lines)
"""``switch_to_managed`` / ``switch_to_observe`` / probe check / exact-count check (12.3 step 5)."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import AuditLog, Node, NodeUserState, Setting, User
from mtpanel.domain.errors import NotFound, ValidationError
from mtpanel.domain.node_mode import (
    MAX_CONFIRMED_IDS,
    WRITE_PATH_ERRORS,
    ConfirmedSet,
    SwitchRefused,
    check_probe_result,
    confirm_all_expected,
    load_switch_record,
    pending_switch_nodes,
    switch_key,
    switch_to_managed,
    switch_to_observe,
    verify_switch,
)
from mtpanel.timeutil import FakeClock
from tests.unit.test_node_mode_support import (
    ACTOR,
    NOW,
    mk_node,
    mk_state,
    mk_user,
    put_setting,
    put_summary,
    standard_node,
)

CLOCK = FakeClock(NOW)


async def node_with_expected(session: AsyncSession) -> tuple[Node, ConfirmedSet]:
    """Three matching users, one expired-but-enabled, one limited; no _probe row yet."""
    node, _ = await standard_node(session)
    late = await mk_user(session, "late", expires_at=NOW - 3600)
    await mk_state(session, node, late, obs="enabled_but_expired")
    limited = await mk_user(session, "limited", expires_at=NOW + 86_400)
    await mk_state(session, node, limited, obs="limited")
    confirmed = await confirm_all_expected(session, node.id, NOW)
    assert confirmed.ids == {"probe_create:_probe", "expire_disable:late", "limits_clear:limited"}
    return node, confirmed


async def setting(session: AsyncSession, key: str) -> object | None:
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == key))
    return None if raw is None else json.loads(raw)


async def actions(session: AsyncSession) -> list[str]:
    return list(await session.scalars(select(AuditLog.action).order_by(AuditLog.id)))


async def test_switch_success(session: AsyncSession) -> None:
    node, confirmed = await node_with_expected(session)
    result = await switch_to_managed(
        session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK
    )
    assert result.changed and result.expected_count == 3
    assert result.users == ("_probe", "late", "limited")
    await session.refresh(node)
    assert node.mode == "managed"
    assert node.sync_paused is False
    # the probe user exists, is hidden, has no plan and a fresh row on the node
    probe = (await session.execute(select(User).where(User.username == "_probe"))).scalar_one()
    assert probe.is_system and probe.plan_id is None and probe.expires_at is None
    assert len(probe.secret) == 32
    states = (
        (await session.execute(select(NodeUserState).where(NodeUserState.node_id == node.id)))
        .scalars()
        .all()
    )
    assert len(states) == 6
    assert all(s.applied_rev == 0 for s in states)
    # the record
    record = await load_switch_record(session, node.id)
    assert record is not None
    assert (record.state, record.at, record.expected_count, record.by) == ("pending", NOW, 3, ACTOR)
    assert len(record.usernames_hash) == 16
    # the guard permission covers exactly the confirmed (non probe-less) users
    allow = await setting(session, f"sync.allow_set.{node.id}")
    ids = {
        row.username: row.id
        for row in (await session.execute(select(User.id, User.username))).all()
    }
    assert isinstance(allow, dict)
    assert allow["users"] == sorted([ids["_probe"], ids["late"], ids["limited"]])
    assert await actions(session) == [
        "user.probe_create",
        "node.sync_allow_set",
        "node.mode_managed",
    ]
    # nothing secret in any audit row
    dump = " ".join(
        str(r) for r in (await session.execute(select(AuditLog.diff_json, AuditLog.summary))).all()
    )
    assert probe.secret not in dump


async def test_switch_with_nothing_but_a_present_probe(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    result = await switch_to_managed(
        session, node.id, confirmed=ConfirmedSet(frozenset()), actor=ACTOR, clock=CLOCK
    )
    assert result.changed and result.expected_count == 0
    assert await setting(session, f"sync.allow_set.{node.id}") is None  # nothing to permit
    record = await load_switch_record(session, node.id)
    assert record is not None and record.expected_count == 0


@pytest.mark.parametrize(
    ("drop", "extra", "code"),
    [
        ("expire_disable:late", None, "confirmation_mismatch"),
        (None, "limits_clear:zed", "confirmation_mismatch"),
        ("probe_create:_probe", "probe_create:other", "confirmation_mismatch"),
        ("probe_create:_probe", None, "confirmation_mismatch"),
    ],
)
async def test_confirmation_must_equal_the_expected_list(
    session: AsyncSession, drop: str | None, extra: str | None, code: str
) -> None:
    node, confirmed = await node_with_expected(session)
    ids = set(confirmed.ids)
    if drop:
        ids.discard(drop)
    if extra:
        ids.add(extra)
    with pytest.raises(SwitchRefused) as info:
        await switch_to_managed(
            session, node.id, confirmed=ConfirmedSet.of(ids), actor=ACTOR, clock=CLOCK
        )
    assert info.value.code == code
    await session.refresh(node)
    assert node.mode == "observe"
    assert await actions(session) == []
    assert (await session.scalar(select(User.id).where(User.username == "_probe"))) is None


async def test_empty_confirmation_is_refused_when_something_is_expected(
    session: AsyncSession,
) -> None:
    node, _ = await node_with_expected(session)
    with pytest.raises(SwitchRefused):
        await switch_to_managed(session, node.id, confirmed=ConfirmedSet(frozenset()), actor=ACTOR)


async def test_race_the_observation_changes_between_gate_and_switch(session: AsyncSession) -> None:
    node, confirmed = await node_with_expected(session)
    # the admin looked at ``confirmed``; meanwhile another user became expired-but-enabled
    newcomer = await mk_user(session, "newcomer", expires_at=NOW - 5)
    await mk_state(session, node, newcomer, obs="enabled_but_expired")
    with pytest.raises(SwitchRefused) as info:
        await switch_to_managed(session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK)
    assert info.value.code == "confirmation_mismatch"
    await session.refresh(node)
    assert node.mode == "observe"


async def test_race_an_unexpected_discrepancy_appears(session: AsyncSession) -> None:
    node, confirmed = await node_with_expected(session)
    await put_summary(session, node, unknown=("intruder",))
    with pytest.raises(SwitchRefused) as info:
        await switch_to_managed(session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK)
    assert info.value.code == "unexpected"


async def test_race_the_observation_went_stale(session: AsyncSession) -> None:
    node, confirmed = await node_with_expected(session)
    with pytest.raises(SwitchRefused) as info:
        await switch_to_managed(
            session, node.id, confirmed=confirmed, actor=ACTOR, clock=FakeClock(NOW + 901)
        )
    assert info.value.code == "stale_observation"


@pytest.mark.parametrize(
    ("node_kw", "code"),
    [
        ({"status": "paused"}, "not_active"),
        ({"status": "error"}, "not_active"),
        ({"sync_paused": True, "sync_paused_reason": "mass_delete"}, "node_paused"),
    ],
)
async def test_node_state_refuses(
    session: AsyncSession, node_kw: dict[str, object], code: str
) -> None:
    node, _ = await standard_node(session, with_probe=True, **node_kw)
    with pytest.raises(SwitchRefused) as info:
        await switch_to_managed(
            session, node.id, confirmed=ConfirmedSet(frozenset()), actor=ACTOR, clock=CLOCK
        )
    assert info.value.code == code
    assert info.value.message


async def test_unknown_node(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await switch_to_managed(
            session, 999, confirmed=ConfirmedSet(frozenset()), actor=ACTOR, clock=CLOCK
        )


async def test_switch_is_idempotent(session: AsyncSession) -> None:
    node, confirmed = await node_with_expected(session)
    first = await switch_to_managed(session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK)
    audits = len(await actions(session))
    again = await switch_to_managed(session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK)
    assert first.changed and not again.changed
    assert len(await actions(session)) == audits
    # a different list on an already managed node is still a harmless no-op
    other = await switch_to_managed(
        session, node.id, confirmed=ConfirmedSet.of(["x:y"]), actor=ACTOR, clock=CLOCK
    )
    assert not other.changed


async def test_switch_resets_every_pair_and_keeps_other_nodes(session: AsyncSession) -> None:
    node, confirmed = await node_with_expected(session)
    other = await mk_node(session, "beta")
    foreign = await mk_user(session, "foreign")
    await mk_state(session, other, foreign, applied_rev=5, attempts=2, last_error_class="server")
    await mk_state(session, node, foreign)
    own = await mk_user(session, "ownerr")
    await mk_state(session, node, own, applied_rev=3, attempts=4, last_error_class="server")
    await put_summary(session, node)
    confirmed = await confirm_all_expected(session, node.id, NOW)
    await switch_to_managed(session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK)
    mine = (
        await session.execute(
            select(NodeUserState).where(
                NodeUserState.node_id == node.id, NodeUserState.user_id == own.id
            )
        )
    ).scalar_one()
    await session.refresh(mine)
    assert (mine.applied_rev, mine.attempts, mine.last_error_class) == (0, 0, None)
    theirs = (
        await session.execute(
            select(NodeUserState).where(
                NodeUserState.node_id == other.id, NodeUserState.user_id == foreign.id
            )
        )
    ).scalar_one()
    assert (theirs.applied_rev, theirs.attempts, theirs.last_error_class) == (5, 2, "server")


# --- back to observe -----------------------------------------------------------------------------


async def test_switch_to_observe_is_idempotent_and_cleans_up(session: AsyncSession) -> None:
    node, confirmed = await node_with_expected(session)
    assert not (await switch_to_observe(session, node.id, actor=ACTOR, clock=CLOCK)).changed
    await switch_to_managed(session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK)
    result = await switch_to_observe(session, node.id, actor=ACTOR, clock=CLOCK)
    assert result.changed
    await session.refresh(node)
    assert node.mode == "observe"
    assert await setting(session, f"sync.allow_set.{node.id}") is None
    record = await load_switch_record(session, node.id)
    assert record is not None and record.state == "cancelled" and record.ended_at == NOW
    assert (await actions(session))[-1] == "node.mode_observe"
    assert not (await switch_to_observe(session, node.id, actor=ACTOR, clock=CLOCK)).changed


async def test_switch_to_observe_lifts_only_switch_pauses(session: AsyncSession) -> None:
    for reason, lifted in (
        ("switch_mismatch", True),
        ("switch_failed", True),
        ("mass_delete", False),
    ):
        node = await mk_node(
            session, f"n-{reason}", mode="managed", sync_paused=True, sync_paused_reason=reason
        )
        await switch_to_observe(session, node.id, actor=ACTOR, clock=CLOCK)
        await session.refresh(node)
        assert node.mode == "observe"
        assert node.sync_paused is (not lifted)
        assert node.sync_paused_reason == (None if lifted else reason)


async def test_switch_to_observe_unknown_node(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await switch_to_observe(session, 4242, actor=ACTOR, clock=CLOCK)


# --- the probe check -------------------------------------------------------------------------------


async def switched(session: AsyncSession) -> tuple[Node, User, NodeUserState]:
    node, confirmed = await node_with_expected(session)
    await switch_to_managed(session, node.id, confirmed=confirmed, actor=ACTOR, clock=CLOCK)
    probe = (await session.execute(select(User).where(User.username == "_probe"))).scalar_one()
    row = (
        await session.execute(
            select(NodeUserState).where(
                NodeUserState.node_id == node.id, NodeUserState.user_id == probe.id
            )
        )
    ).scalar_one()
    return node, probe, row


async def test_probe_check_without_a_switch(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True, mode="managed")
    assert (await check_probe_result(session, node.id, NOW)).state == "no_switch"
    assert (await check_probe_result(session, 777, NOW)).state == "no_switch"


async def test_probe_check_pending_then_ok(session: AsyncSession) -> None:
    node, probe, row = await switched(session)
    assert (await check_probe_result(session, node.id, NOW + 1)).state == "pending"
    row.applied_rev = probe.rev
    await session.flush()
    check = await check_probe_result(session, node.id, NOW + 2)
    assert check.state == "ok"
    record = await load_switch_record(session, node.id)
    assert record is not None and record.probe_ok_at == NOW + 2 and record.state == "pending"
    assert (await check_probe_result(session, node.id, NOW + 3)).state == "ok"


async def test_probe_applied_rev_zero_is_not_ok(session: AsyncSession) -> None:
    node, probe, row = await switched(session)
    probe.rev = 0  # pathological: applied_rev 0 >= rev 0 must still not count as applied
    await session.flush()
    assert row.applied_rev == 0
    assert (await check_probe_result(session, node.id, NOW + 1)).state == "pending"


@pytest.mark.parametrize("error_class", sorted(WRITE_PATH_ERRORS))
async def test_probe_write_path_error_returns_to_observe(
    session: AsyncSession, error_class: str
) -> None:
    node, _probe, row = await switched(session)
    row.last_error_class = error_class
    row.last_attempt_at = NOW + 2
    await session.flush()
    check = await check_probe_result(session, node.id, NOW + 3)
    assert (check.state, check.error_class) == ("failed", error_class)
    await session.refresh(node)
    assert node.mode == "observe"
    record = await load_switch_record(session, node.id)
    assert record is not None and record.state == "failed" and record.error_class == error_class
    assert "node.mode_observe" in await actions(session)
    assert await pending_switch_nodes(session) == []


@pytest.mark.parametrize("error_class", ["transport", "conflict", "not_found", None])
async def test_probe_other_errors_keep_waiting(
    session: AsyncSession, error_class: str | None
) -> None:
    node, _probe, row = await switched(session)
    row.last_error_class = error_class
    row.last_attempt_at = NOW + 2
    await session.flush()
    assert (await check_probe_result(session, node.id, NOW + 3)).state == "pending"
    await session.refresh(node)
    assert node.mode == "managed"


async def test_probe_error_older_than_the_switch_is_ignored(session: AsyncSession) -> None:
    node, _probe, row = await switched(session)
    row.last_error_class = "read_only"
    row.last_attempt_at = NOW - 1
    await session.flush()
    assert (await check_probe_result(session, node.id, NOW + 3)).state == "pending"
    row.last_attempt_at = NOW  # exactly at the switch instant counts
    await session.flush()
    assert (await check_probe_result(session, node.id, NOW + 3)).state == "failed"


# --- the exact-count check -------------------------------------------------------------------------


async def make_clean(session: AsyncSession) -> None:
    await session.execute(text("UPDATE node_user_state SET applied_rev = 1"))
    await session.execute(text("UPDATE users SET rev = 1"))
    await session.flush()


@pytest.mark.parametrize(
    ("applied", "dirty", "state"),
    [
        (3, False, "verified"),
        (3, True, "pending"),
        (2, True, "pending"),
        (4, True, "mismatch"),
        (4, False, "mismatch"),
        (2, False, "mismatch"),
        (0, False, "mismatch"),
        (None, False, "verified"),
        (None, True, "pending"),
    ],
)
async def test_verify_matrix(
    session: AsyncSession, applied: int | None, dirty: bool, state: str
) -> None:
    node, _, _ = await switched(session)
    if not dirty:
        await make_clean(session)
    result = await verify_switch(session, node.id, NOW + 60, applied=applied)
    assert result.state == state
    assert result.expected == 3
    await session.refresh(node)
    record = await load_switch_record(session, node.id)
    assert record is not None
    if state == "mismatch":
        assert (node.sync_paused, node.sync_paused_reason) == (True, "switch_mismatch")
        assert record.state == "mismatch" and record.applied == applied
        assert "node.switch_mismatch" in await actions(session)
    else:
        assert node.sync_paused is False
        assert record.state == ("verified" if state == "verified" else "pending")
    if state == "verified":
        assert record.checked is (applied is not None)


async def test_verify_is_terminal_and_idempotent(session: AsyncSession) -> None:
    node, _, _ = await switched(session)
    await make_clean(session)
    assert (await verify_switch(session, node.id, NOW + 60, applied=3)).state == "verified"
    audits = len(await actions(session))
    assert (await verify_switch(session, node.id, NOW + 61, applied=9)).state == "none"
    assert len(await actions(session)) == audits
    await session.refresh(node)
    assert node.sync_paused is False


async def test_verify_ignores_unswitched_nodes(session: AsyncSession) -> None:
    node, _ = await standard_node(session, with_probe=True)
    assert (await verify_switch(session, node.id, NOW, applied=0)).state == "none"
    assert (await verify_switch(session, 4242, NOW, applied=0)).state == "none"
    managed = await mk_node(session, "m", mode="managed")
    assert (await verify_switch(session, managed.id, NOW, applied=0)).state == "none"


async def test_pending_switch_nodes_lists_only_managed_pending(session: AsyncSession) -> None:
    node, _, _ = await switched(session)
    other = await mk_node(session, "o", mode="observe")
    await put_setting(
        session,
        switch_key(other.id),
        {"state": "pending", "at": NOW, "expected_count": 0, "usernames_hash": ""},
    )
    await put_setting(session, "managed.switch.abc", {"state": "pending"})
    await put_setting(session, "managed.switch.", {"state": "pending"})
    assert await pending_switch_nodes(session) == [node.id]


async def test_damaged_records_are_ignored(session: AsyncSession) -> None:
    node = await mk_node(session, "d", mode="managed")
    for value in (
        "not json",
        "[1]",
        '{"state":"pending"}',
        '{"state":3,"at":1,"expected_count":1}',
    ):
        await session.execute(
            text(
                "INSERT OR REPLACE INTO settings (key, value_json, updated_at) VALUES (:k, :v, 1)"
            ),
            {"k": switch_key(node.id), "v": value},
        )
        assert await load_switch_record(session, node.id) is None
    assert await load_switch_record(session, 2**70) is None


# --- ConfirmedSet ----------------------------------------------------------------------------------


def test_confirmed_set_from_text() -> None:
    parsed = ConfirmedSet.from_text(
        "# list\n\nlimits_clear:a\n  expire_disable:b  \nlimits_clear:a\n"
    )
    assert parsed.ids == {"limits_clear:a", "expire_disable:b"}
    assert ConfirmedSet.from_text("").ids == frozenset()


def test_confirmed_set_limit() -> None:
    with pytest.raises(ValidationError):
        ConfirmedSet.of(f"limits_clear:u{i}" for i in range(MAX_CONFIRMED_IDS + 1))
    assert len(ConfirmedSet.of(f"limits_clear:u{i}" for i in range(10)).ids) == 10


async def test_write_path_error_on_any_pair_counts_until_the_probe_succeeds(
    session: AsyncSession,
) -> None:
    node, probe, _probe_row = await switched(session)
    other = (
        (
            await session.execute(
                select(NodeUserState).where(
                    NodeUserState.node_id == node.id, NodeUserState.user_id != probe.id
                )
            )
        )
        .scalars()
        .first()
    )
    assert other is not None
    other.last_error_class = "read_only"
    other.last_attempt_at = NOW + 1
    await session.flush()
    assert (await check_probe_result(session, node.id, NOW + 2)).state == "failed"


async def test_probe_success_wins_over_errors_of_other_pairs(session: AsyncSession) -> None:
    node, probe, probe_row = await switched(session)
    probe_row.applied_rev = probe.rev
    other = (
        (
            await session.execute(
                select(NodeUserState).where(
                    NodeUserState.node_id == node.id, NodeUserState.user_id != probe.id
                )
            )
        )
        .scalars()
        .first()
    )
    assert other is not None
    other.last_error_class = "server"
    other.last_attempt_at = NOW + 1
    await session.flush()
    assert (await check_probe_result(session, node.id, NOW + 2)).state == "ok"
    await session.refresh(node)
    assert node.mode == "managed"


def test_write_path_error_classes_are_exactly_these() -> None:
    assert {"read_only", "server", "auth"} == WRITE_PATH_ERRORS
