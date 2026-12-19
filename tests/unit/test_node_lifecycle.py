# ruff: noqa: PT018  (``assert x is not None and x.y`` is the narrowing idiom used throughout)
"""``domain.node_lifecycle``: start, pause and resume observation (design 1.3, 9.4, 12.2).

The truth table of every (status, action) pair is written out here independently of the module's
own table, so that changing a cell of either one fails a test.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Node
from mtpanel.domain import node_lifecycle as lc
from mtpanel.domain.errors import Conflict, NotFound
from mtpanel.domain.node_lifecycle import (
    DecisionKind,
    LifecycleAction,
    NoApiAddress,
    TransitionRefused,
    describe_transitions,
    pause_observing,
    plan_transition,
    resume_observing,
    start_observing,
)
from mtpanel.timeutil import FakeClock
from mtpanel.worker.observe import POLLABLE_STATUSES
from tests.unit.test_domain_support import ACTOR, audit_rows, make_clock, make_node

START, PAUSE, RESUME = LifecycleAction.START, LifecycleAction.PAUSE, LifecycleAction.RESUME
CHANGE, NOOP, REFUSE = DecisionKind.CHANGE, DecisionKind.NOOP, DecisionKind.REFUSE

STATUSES = ("new", "provisioning", "active", "error", "paused", "removed")

#: (status, action) -> (kind, resulting status). Written out by hand: the reference table.
TRUTH: dict[tuple[str, LifecycleAction], tuple[DecisionKind, str]] = {
    ("new", START): (CHANGE, "active"),
    ("new", PAUSE): (REFUSE, "new"),
    ("new", RESUME): (REFUSE, "new"),
    ("provisioning", START): (REFUSE, "provisioning"),
    ("provisioning", PAUSE): (REFUSE, "provisioning"),
    ("provisioning", RESUME): (REFUSE, "provisioning"),
    ("active", START): (NOOP, "active"),
    ("active", PAUSE): (CHANGE, "paused"),
    ("active", RESUME): (NOOP, "active"),
    ("error", START): (NOOP, "error"),
    ("error", PAUSE): (CHANGE, "paused"),
    ("error", RESUME): (NOOP, "error"),
    ("paused", START): (CHANGE, "active"),
    ("paused", PAUSE): (NOOP, "paused"),
    ("paused", RESUME): (CHANGE, "active"),
    ("removed", START): (REFUSE, "removed"),
    ("removed", PAUSE): (REFUSE, "removed"),
    ("removed", RESUME): (REFUSE, "removed"),
}
ALL_PAIRS = [(s, a) for s in STATUSES for a in (START, PAUSE, RESUME)]

CALL: dict[LifecycleAction, Callable[..., Awaitable[lc.LifecycleResult]]] = {
    START: start_observing,
    PAUSE: pause_observing,
    RESUME: resume_observing,
}
AUDIT_ACTION = {
    START: "node.observe_start",
    PAUSE: "node.observe_pause",
    RESUME: "node.observe_resume",
}

NOW = make_clock().now()


def audit_action_of(status: str, action: LifecycleAction) -> str:
    """The audit action a change writes: a start of a paused node is audited as a resume."""
    if action is START and status == "paused":
        return "node.observe_resume"
    return AUDIT_ACTION[action]


async def set_node(session: AsyncSession, node_id: int, **columns: Any) -> None:
    sets = ", ".join(f"{name} = :{name}" for name in columns)
    await session.execute(
        text(f"UPDATE nodes SET {sets} WHERE id = :id"), {"id": node_id, **columns}
    )


async def db_node(session: AsyncSession, node_id: int) -> Node:
    return (
        await session.execute(
            select(Node).where(Node.id == node_id).execution_options(populate_existing=True)
        )
    ).scalar_one()


async def node_in(session: AsyncSession, status: str, **columns: Any) -> int:
    """A new node (named after how many nodes exist) forced into ``status`` / ``columns``."""
    count = (await session.execute(select(func.count()).select_from(Node))).scalar_one()
    row = await make_node(session, name=f"node-{count}", awg_ip=f"10.66.0.{20 + count}")
    await set_node(session, row.id, status=status, **columns)
    return row.id


# --- the table, pure ------------------------------------------------------------------------


def test_the_reference_table_covers_every_pair() -> None:
    assert set(TRUTH) == set(ALL_PAIRS)
    assert len(TRUTH) == 18


@pytest.mark.parametrize(("status", "action"), ALL_PAIRS)
def test_plan_transition_matches_the_reference_table(status: str, action: LifecycleAction) -> None:
    decision = plan_transition(status, action)
    kind, result = TRUTH[(status, action)]
    assert decision.kind is kind
    if kind is CHANGE:
        assert decision.to_status == result
        assert decision.message == decision.message_en == ""
    elif kind is NOOP:
        assert decision.to_status is None
    else:
        assert decision.to_status is None
        assert decision.message and decision.message_en  # both languages say why


def test_an_unknown_status_is_refused_for_every_action() -> None:
    for action in (START, PAUSE, RESUME):
        decision = plan_transition("exploded", action)
        assert decision.kind is REFUSE
        assert "Неизвестное" in decision.message


@pytest.mark.parametrize(
    ("status", "needle"),
    [
        ("removed", "удалена"),
        ("provisioning", "установка"),
    ],
)
def test_refusal_messages_name_the_reason(status: str, needle: str) -> None:
    message = plan_transition(status, START).message
    assert needle in message.lower()


def test_new_pause_and_resume_point_at_starting_first() -> None:
    for action in (PAUSE, RESUME):
        decision = plan_transition("new", action)
        assert "сначала" in decision.message
        assert "start" in decision.message_en


# --- properties of the pure table -----------------------------------------------------------

ACTIONS = st.sampled_from([START, PAUSE, RESUME])


@settings(derandomize=True, max_examples=300, deadline=None)
@given(st.sampled_from(STATUSES), st.lists(ACTIONS, max_size=40))
def test_property_walks_keep_the_invariants(first: str, actions: list[LifecycleAction]) -> None:
    status = first
    for action in actions:
        decision = plan_transition(status, action)
        if decision.kind is CHANGE:
            assert decision.to_status in ("active", "paused")
            assert decision.to_status != status  # a change really changes something
            assert status in ("new", "active", "error", "paused")
            new = decision.to_status
        else:
            new = status
        if status in ("removed", "provisioning"):
            assert decision.kind is REFUSE and new == status  # absorbing: nothing moves them
        if new == "paused":
            assert status == "paused" or action is PAUSE  # only a pause gets a node paused
        if status == "new":
            assert new in ("new", "active") and (new == "active") == (action is START)
        status = new
        assert status in STATUSES


@settings(derandomize=True, max_examples=200, deadline=None)
@given(st.sampled_from(STATUSES), ACTIONS)
def test_property_a_repeated_action_is_a_no_op_or_still_refused(
    status: str, action: LifecycleAction
) -> None:
    first = plan_transition(status, action)
    after = first.to_status if first.kind is CHANGE else status
    again = plan_transition(after, action)
    if first.kind is REFUSE:
        assert again.kind is REFUSE and after == status
    else:
        assert again.kind is NOOP


@settings(derandomize=True, max_examples=200, deadline=None)
@given(st.sampled_from(("active", "error")), st.integers(min_value=1, max_value=5))
def test_property_pause_then_resume_round_trips_to_a_pollable_node(first: str, rounds: int) -> None:
    status = first
    for _ in range(rounds):
        status = plan_transition(status, PAUSE).to_status or status
        assert status == "paused"
        status = plan_transition(status, RESUME).to_status or status
        assert status == "active" and status in POLLABLE_STATUSES


@settings(derandomize=True, max_examples=100, deadline=None)
@given(st.text(max_size=12))
def test_property_describe_transitions_never_offers_a_refused_action(status: str) -> None:
    view = describe_transitions(status)
    for action, offered in (
        (START, view.can_start),
        (PAUSE, view.can_pause),
        (RESUME, view.can_resume),
    ):
        if offered:
            assert plan_transition(status, action).kind is CHANGE
    assert view.label and view.tone


# --- describe_transitions -------------------------------------------------------------------

#: status -> (label, tone, can_start, can_pause, can_resume)
VIEW = {
    "new": ("не наблюдается", "secondary", True, False, False),
    "active": ("наблюдается", "success", False, True, False),
    "error": ("наблюдается, нода не отвечает", "danger", False, True, False),
    "paused": ("опрос приостановлен", "warning", False, False, True),
    "provisioning": ("идёт установка", "info", False, False, False),
    "removed": ("удалена из реестра", "dark", False, False, False),
}


@pytest.mark.parametrize("status", STATUSES)
def test_describe_transitions_words_and_buttons(status: str) -> None:
    view = describe_transitions(status)
    label, tone, can_start, can_pause, can_resume = VIEW[status]
    assert (view.status, view.label, view.tone) == (status, label, tone)
    assert (view.can_start, view.can_pause, view.can_resume) == (can_start, can_pause, can_resume)
    assert bool(view.hint) == (status != "removed")


def test_describe_transitions_for_an_unknown_status_offers_nothing() -> None:
    view = describe_transitions("exploded")
    assert (view.can_start, view.can_pause, view.can_resume) == (False, False, False)
    assert view.label == "состояние неизвестно"


@pytest.mark.parametrize("status", STATUSES)
def test_every_offered_button_really_changes_the_node(status: str) -> None:
    view = describe_transitions(status)
    for action, offered in (
        (START, view.can_start),
        (PAUSE, view.can_pause),
        (RESUME, view.can_resume),
    ):
        if offered:
            assert plan_transition(status, action).kind is CHANGE, (status, action)


def test_start_of_a_paused_node_works_but_is_not_offered() -> None:
    assert plan_transition("paused", START).kind is CHANGE
    assert describe_transitions("paused").can_start is False


def test_hints_say_what_the_state_means() -> None:
    assert "каждую минуту" in describe_transitions("new").hint
    assert "не опрашивает" in describe_transitions("paused").hint
    assert "не удались" in describe_transitions("error").hint


# --- the table against the database ---------------------------------------------------------


@pytest.mark.parametrize(("status", "action"), ALL_PAIRS)
async def test_every_pair_against_the_database(
    session: AsyncSession, status: str, action: LifecycleAction
) -> None:
    node_id = await node_in(session, status)
    before = await db_node(session, node_id)
    updated_before = before.updated_at
    kind, result = TRUTH[(status, action)]
    clock = FakeClock(NOW + 500)

    if kind is REFUSE:
        with pytest.raises(TransitionRefused) as info:
            await CALL[action](session, node_id, actor=ACTOR, clock=clock)
        assert isinstance(info.value, Conflict)
        assert (info.value.status, info.value.action) == (status, action.value)
        assert info.value.message and info.value.message_en
        assert await audit_rows(session, audit_action_of(status, action)) == []
    else:
        outcome = await CALL[action](session, node_id, actor=ACTOR, clock=clock)
        assert outcome.changed is (kind is CHANGE)
        assert outcome.previous_status == status
        assert outcome.action is action
        assert outcome.node.status == result
        rows = await audit_rows(session, audit_action_of(status, action))
        if kind is NOOP:
            assert rows == []
        else:
            assert len(rows) == 1

    after = await db_node(session, node_id)
    assert after.status == result
    assert after.updated_at == (clock.now() if kind is CHANGE else updated_before)
    all_lifecycle = [r for r in await audit_rows(session) if r.action.startswith("node.observe_")]
    assert len(all_lifecycle) == (1 if kind is CHANGE else 0)


# --- start ----------------------------------------------------------------------------------


async def test_start_activates_a_new_node_without_an_api_key(session: AsyncSession) -> None:
    row = await make_node(session)
    assert row.status == "new" and row.has_api_auth is False
    clock = FakeClock(NOW + 10)
    outcome = await start_observing(session, row.id, actor=ACTOR, clock=clock)
    assert outcome.changed is True
    node = outcome.node
    assert (node.status, node.mode, node.layout) == ("active", "observe", "managed")
    assert node.paused_at is None and node.fast_fail_streak == 0
    assert node.has_api_auth is False  # shadow mode: no auth header needed
    assert node.updated_at == NOW + 10
    stored = await db_node(session, row.id)
    assert stored.status in POLLABLE_STATUSES


async def test_start_keeps_the_stored_api_key_untouched(session: AsyncSession) -> None:
    row = await make_node(session)
    blob = b"opaque-ciphertext"
    await set_node(session, row.id, api_auth_enc=blob, api_auth_prev_enc=blob + b"2")
    outcome = await start_observing(session, row.id, actor=ACTOR, clock=make_clock())
    assert outcome.node.has_api_auth and outcome.node.has_api_auth_prev
    stored = await db_node(session, row.id)
    assert (stored.api_auth_enc, stored.api_auth_prev_enc) == (blob, blob + b"2")


async def test_start_audit_row(session: AsyncSession) -> None:
    row = await make_node(session, name="node-x")
    clock = FakeClock(NOW + 77)
    await start_observing(session, row.id, actor="admin:7", clock=clock)
    (entry,) = await audit_rows(session, "node.observe_start")
    assert (entry.actor, entry.entity_type, entry.entity_id) == ("admin:7", "node", row.id)
    assert entry.at == NOW + 77
    assert entry.summary == "Начато наблюдение за нодой node-x"
    assert json.loads(entry.diff_json or "") == {"status": {"from": "new", "to": "active"}}


async def test_start_is_idempotent(session: AsyncSession) -> None:
    row = await make_node(session)
    first = await start_observing(session, row.id, actor=ACTOR, clock=FakeClock(NOW + 5))
    second = await start_observing(session, row.id, actor=ACTOR, clock=FakeClock(NOW + 900))
    assert (first.changed, second.changed) == (True, False)
    assert second.previous_status == "active"
    assert second.node.updated_at == NOW + 5  # the no-op did not touch the row
    assert len(await audit_rows(session, "node.observe_start")) == 1


@pytest.mark.parametrize("status", ["active", "error"])
async def test_start_of_an_observed_node_does_not_reset_its_failures(
    session: AsyncSession, status: str
) -> None:
    node_id = await node_in(session, status, fast_fail_streak=4, last_poll_error="timeout")
    outcome = await start_observing(session, node_id, actor=ACTOR, clock=make_clock())
    assert outcome.changed is False
    stored = await db_node(session, node_id)
    assert (stored.status, stored.fast_fail_streak, stored.last_poll_error) == (
        status,
        4,
        "timeout",
    )


@pytest.mark.parametrize(
    "columns",
    [
        {"awg_ip": ""},
        {"awg_ip": "   "},
        {"awg_ip": "not-an-ip"},
        {"awg_ip": "10.66.0.999"},
        {"awg_ip": "0.0.0.0"},  # noqa: S104
        {"api_port": 0},
        {"api_port": -1},
        {"api_port": 65536},
        {"api_port": 1_000_000},
    ],
)
async def test_start_needs_a_usable_api_address(
    session: AsyncSession, columns: dict[str, Any]
) -> None:
    node_id = await node_in(session, "new", **columns)
    with pytest.raises(NoApiAddress) as info:
        await start_observing(session, node_id, actor=ACTOR, clock=make_clock())
    assert isinstance(info.value, Conflict) and info.value.field == "awg_ip"
    assert "адрес API" in info.value.message and "API address" in info.value.message_en
    assert (await db_node(session, node_id)).status == "new"
    assert await audit_rows(session) == [
        r for r in await audit_rows(session) if r.action == "node.create"
    ]


@pytest.mark.parametrize("value", ["abc", "9091x", ""])
async def test_start_refuses_a_non_numeric_api_port(session: AsyncSession, value: str) -> None:
    """SQLite lets an INTEGER column hold text; the pollers would build a nonsense URL."""
    node_id = await node_in(session, "new", api_port=value)
    with pytest.raises(NoApiAddress):
        await start_observing(session, node_id, actor=ACTOR, clock=make_clock())
    assert (await db_node(session, node_id)).status == "new"


@pytest.mark.parametrize("columns", [{"api_port": 1}, {"api_port": 65535}])
async def test_start_accepts_the_boundary_ports(
    session: AsyncSession, columns: dict[str, Any]
) -> None:
    node_id = await node_in(session, "new", **columns)
    outcome = await start_observing(session, node_id, actor=ACTOR, clock=make_clock())
    assert outcome.node.status == "active"


async def test_start_accepts_an_ipv6_api_address(session: AsyncSession) -> None:
    node_id = await node_in(session, "new", awg_ip="fd00::11")
    assert (await start_observing(session, node_id, actor=ACTOR)).node.status == "active"


async def test_start_forces_observe_mode_and_records_it(session: AsyncSession) -> None:
    node_id = await node_in(session, "new", mode="managed")
    outcome = await start_observing(session, node_id, actor=ACTOR, clock=make_clock())
    assert outcome.node.mode == "observe"
    (entry,) = await audit_rows(session, "node.observe_start")
    assert json.loads(entry.diff_json or "")["mode"] == {"from": "managed", "to": "observe"}


async def test_start_never_switches_a_node_to_managed(session: AsyncSession) -> None:
    for status in ("new", "paused"):
        node_id = await node_in(session, status)
        await start_observing(session, node_id, actor=ACTOR, clock=make_clock())
        assert (await db_node(session, node_id)).mode == "observe"


async def test_start_of_a_paused_node_acts_like_resume(session: AsyncSession) -> None:
    node_id = await node_in(
        session, "paused", paused_at=NOW - 100, fast_fail_streak=9, last_poll_error="timeout"
    )
    outcome = await start_observing(session, node_id, actor=ACTOR, clock=make_clock())
    assert outcome.changed is True
    node = await db_node(session, node_id)
    assert (node.status, node.paused_at, node.fast_fail_streak, node.last_poll_error) == (
        "active",
        None,
        0,
        None,
    )
    assert len(await audit_rows(session, "node.observe_resume")) == 1  # a resume, audited as one
    assert await audit_rows(session, "node.observe_start") == []


async def test_start_refuses_a_removed_and_a_provisioning_node_with_a_clear_message(
    session: AsyncSession,
) -> None:
    removed = await node_in(session, "removed")
    provisioning = await make_node(session, name="node-b", awg_ip="10.66.0.12")
    await set_node(session, provisioning.id, status="provisioning")
    with pytest.raises(TransitionRefused, match="удалена"):
        await start_observing(session, removed, actor=ACTOR)
    with pytest.raises(TransitionRefused, match="установка"):
        await start_observing(session, provisioning.id, actor=ACTOR)


# --- pause ----------------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["active", "error"])
async def test_pause_stops_observation_and_stamps_paused_at(
    session: AsyncSession, status: str
) -> None:
    node_id = await node_in(session, status, fast_fail_streak=2, last_poll_error="timeout")
    clock = FakeClock(NOW + 321)
    outcome = await pause_observing(session, node_id, actor="admin:3", clock=clock)
    assert outcome.changed is True
    node = await db_node(session, node_id)
    assert node.status == "paused" and node.status not in POLLABLE_STATUSES
    assert node.paused_at == NOW + 321 and node.updated_at == NOW + 321
    # pausing does not rewrite the failure history; resume resets it
    assert (node.fast_fail_streak, node.last_poll_error) == (2, "timeout")
    (entry,) = await audit_rows(session, "node.observe_pause")
    assert entry.actor == "admin:3" and entry.entity_id == node_id and entry.at == NOW + 321
    diff = json.loads(entry.diff_json or "")
    assert diff["status"] == {"from": status, "to": "paused"}
    assert diff["paused_at"] == {"from": None, "to": NOW + 321}
    assert diff["effect"] == "polling_and_alerts_only"


async def test_pause_summary_says_only_polling_and_alerts_stop(session: AsyncSession) -> None:
    row = await make_node(session, name="node-q")
    await start_observing(session, row.id, actor=ACTOR, clock=make_clock())
    await pause_observing(session, row.id, actor=ACTOR, clock=make_clock())
    (entry,) = await audit_rows(session, "node.observe_pause")
    assert entry.summary is not None
    assert "node-q" in entry.summary
    assert "только опрос и оповещения" in entry.summary
    assert "telemt продолжает работать" in entry.summary


async def test_pause_is_idempotent(session: AsyncSession) -> None:
    node_id = await node_in(session, "active")
    first = await pause_observing(session, node_id, actor=ACTOR, clock=FakeClock(NOW + 1))
    second = await pause_observing(session, node_id, actor=ACTOR, clock=FakeClock(NOW + 1000))
    assert (first.changed, second.changed) == (True, False)
    node = await db_node(session, node_id)
    assert node.paused_at == NOW + 1 and node.updated_at == NOW + 1  # not moved by the no-op
    assert len(await audit_rows(session, "node.observe_pause")) == 1


async def test_pause_of_a_new_node_says_to_start_first(session: AsyncSession) -> None:
    node_id = await node_in(session, "new")
    with pytest.raises(TransitionRefused, match="сначала"):
        await pause_observing(session, node_id, actor=ACTOR)
    assert (await db_node(session, node_id)).paused_at is None


# --- resume ---------------------------------------------------------------------------------


async def test_resume_reactivates_and_resets_the_failure_state(session: AsyncSession) -> None:
    node_id = await node_in(
        session, "paused", paused_at=NOW - 4000, fast_fail_streak=11, last_poll_error="full: x"
    )
    clock = FakeClock(NOW + 60)
    outcome = await resume_observing(session, node_id, actor="admin:4", clock=clock)
    assert outcome.changed is True and outcome.previous_status == "paused"
    node = await db_node(session, node_id)
    assert node.status == "active" and node.status in POLLABLE_STATUSES
    assert (node.paused_at, node.fast_fail_streak, node.last_poll_error) == (None, 0, None)
    assert node.updated_at == NOW + 60
    (entry,) = await audit_rows(session, "node.observe_resume")
    assert entry.actor == "admin:4" and entry.summary is not None and "возобновлён" in entry.summary
    diff = json.loads(entry.diff_json or "")
    assert diff == {
        "status": {"from": "paused", "to": "active"},
        "paused_at": {"from": NOW - 4000, "to": None},
        "fast_fail_streak": {"from": 11, "to": 0},
        "last_poll_error": "cleared",
    }
    assert "full: x" not in (entry.diff_json or "")  # the error text stays out of the audit log


async def test_resume_keeps_the_mode_of_the_node(session: AsyncSession) -> None:
    node_id = await node_in(session, "paused", mode="managed", paused_at=NOW)
    await resume_observing(session, node_id, actor=ACTOR, clock=make_clock())
    assert (await db_node(session, node_id)).mode == "managed"  # only start forces observe


async def test_resume_of_a_clean_paused_node_audits_only_the_status(session: AsyncSession) -> None:
    node_id = await node_in(session, "paused")
    await resume_observing(session, node_id, actor=ACTOR, clock=make_clock())
    (entry,) = await audit_rows(session, "node.observe_resume")
    assert json.loads(entry.diff_json or "") == {"status": {"from": "paused", "to": "active"}}


async def test_resume_requires_an_api_address_too(session: AsyncSession) -> None:
    node_id = await node_in(session, "paused", paused_at=NOW, api_port=0)
    with pytest.raises(NoApiAddress):
        await resume_observing(session, node_id, actor=ACTOR)
    assert (await db_node(session, node_id)).status == "paused"


async def test_resume_of_an_observed_node_is_a_no_op(session: AsyncSession) -> None:
    node_id = await node_in(session, "error", fast_fail_streak=5)
    outcome = await resume_observing(session, node_id, actor=ACTOR, clock=make_clock())
    assert outcome.changed is False
    assert (await db_node(session, node_id)).fast_fail_streak == 5


async def test_a_full_cycle(session: AsyncSession) -> None:
    row = await make_node(session)
    clock = FakeClock(NOW)
    seen: list[str] = []
    for step, action in enumerate((START, PAUSE, RESUME, PAUSE, START)):
        clock.advance(10)
        outcome = await CALL[action](session, row.id, actor=ACTOR, clock=clock)
        seen.append(outcome.node.status)
        assert outcome.changed is True, step
    assert seen == ["active", "paused", "active", "paused", "active"]
    kinds = [r.action for r in await audit_rows(session) if r.action.startswith("node.observe_")]
    assert kinds == [
        "node.observe_start",
        "node.observe_pause",
        "node.observe_resume",
        "node.observe_pause",
        "node.observe_resume",  # the last start was from paused
    ]


# --- ids ------------------------------------------------------------------------------------


@pytest.mark.parametrize("action", [START, PAUSE, RESUME])
@pytest.mark.parametrize("bad_id", [0, -1, 999, 2**63, 2**80, True])
async def test_unknown_ids_are_not_found(
    session: AsyncSession, action: LifecycleAction, bad_id: int
) -> None:
    await make_node(session)
    with pytest.raises(NotFound):
        await CALL[action](session, bad_id, actor=ACTOR)


async def test_not_found_has_a_russian_message(session: AsyncSession) -> None:
    with pytest.raises(NotFound) as info:
        await start_observing(session, 12345, actor=ACTOR)
    assert info.value.message == "Нода не найдена"


# --- transactions and concurrency -----------------------------------------------------------


async def test_the_domain_never_commits(
    session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    row = await make_node(session)
    await session.commit()
    await start_observing(session, row.id, actor=ACTOR, clock=make_clock())
    await session.flush()
    async with read_session(sessionmaker) as other:
        assert (await db_node(other, row.id)).status == "new"  # not visible: nothing committed
        assert await audit_rows(other, "node.observe_start") == []
    await session.rollback()
    async with read_session(sessionmaker) as other:
        assert (await db_node(other, row.id)).status == "new"


async def test_a_failed_action_leaves_nothing_behind(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as s:
        row = await make_node(s)
    with pytest.raises(TransitionRefused):
        async with write_tx(sessionmaker) as s:
            await pause_observing(s, row.id, actor=ACTOR)
    async with read_session(sessionmaker) as s:
        node = await db_node(s, row.id)
        assert (node.status, node.paused_at) == ("new", None)
        assert [r.action for r in await audit_rows(s)] == ["node.create"]


async def test_two_starts_racing_change_the_node_once(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as s:
        row = await make_node(s)

    async def go(who: str) -> lc.LifecycleResult:
        async with write_tx(sessionmaker) as s:
            return await start_observing(s, row.id, actor=who, clock=make_clock())

    results = await asyncio.gather(*(go(f"admin:{n}") for n in range(8)))
    assert sorted(r.changed for r in results) == [False] * 7 + [True]
    assert all(r.node.status == "active" for r in results)
    async with read_session(sessionmaker) as s:
        assert len(await audit_rows(s, "node.observe_start")) == 1


async def test_a_pause_racing_a_start_leaves_a_consistent_node(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as s:
        row = await make_node(s)
        await set_node(s, row.id, status="active")

    async def pause() -> str:
        try:
            async with write_tx(sessionmaker) as s:
                return (
                    "paused" if (await pause_observing(s, row.id, actor=ACTOR)).changed else "noop"
                )
        except TransitionRefused:
            return "refused"

    async def start() -> str:
        async with write_tx(sessionmaker) as s:
            return "started" if (await start_observing(s, row.id, actor=ACTOR)).changed else "noop"

    outcomes = await asyncio.gather(pause(), start(), pause(), start())
    async with read_session(sessionmaker) as s:
        node = await db_node(s, row.id)
        changes = [r for r in await audit_rows(s) if r.action.startswith("node.observe_")]
    assert outcomes.count("paused") + outcomes.count("started") == len(changes)
    assert (node.status == "paused") == (node.paused_at is not None)
    assert node.status in {"active", "paused"}


@pytest.mark.parametrize("status", STATUSES)
async def test_random_sequences_follow_the_reference_model(
    session: AsyncSession, status: str
) -> None:
    import random

    node_id = await node_in(session, status, **({"paused_at": NOW} if status == "paused" else {}))
    rng = random.Random(f"lifecycle-{status}")
    model, changes = status, 0
    for _ in range(60):
        action = rng.choice((START, PAUSE, RESUME))
        kind, expected = TRUTH[(model, action)]
        if kind is REFUSE:
            with pytest.raises(TransitionRefused):
                await CALL[action](session, node_id, actor=ACTOR, clock=make_clock())
        else:
            outcome = await CALL[action](session, node_id, actor=ACTOR, clock=make_clock())
            assert outcome.changed is (kind is CHANGE)
            changes += kind is CHANGE
        model = expected
        node = await db_node(session, node_id)
        assert node.status == model
        assert node.mode == "observe"
        assert (node.paused_at is not None) == (model == "paused")
        assert (node.status in POLLABLE_STATUSES) == (model in ("active", "error"))
    rows = [r for r in await audit_rows(session) if r.action.startswith("node.observe_")]
    assert len(rows) == changes


# --- audit hygiene --------------------------------------------------------------------------


async def test_audit_rows_carry_no_credentials(session: AsyncSession) -> None:
    row = await make_node(session)
    planted = "Bearer 00112233445566778899aabbccddeeff"
    await set_node(
        session, row.id, last_poll_error=f"401 {planted}", status="paused", paused_at=NOW
    )
    await resume_observing(session, row.id, actor=ACTOR, clock=make_clock())
    await pause_observing(session, row.id, actor=ACTOR, clock=make_clock())
    blob = "\n".join(f"{r.action}|{r.summary}|{r.diff_json}" for r in await audit_rows(session))
    assert planted not in blob and "00112233445566778899aabbccddeeff" not in blob
