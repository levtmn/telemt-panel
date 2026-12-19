"""Regression tests from the independent review of the domain layer.

Each test pins one defect that the first implementation had: a silently re-labelled disable reason,
a crash on case-variant legacy names, ``OverflowError`` (a 500) for ids beyond SQLite's range,
an "expiring within N days" window that dropped a moment in the last minute of its last day,
links to a removed node, and two inputs that later break an e-mail header or a TOML file.
"""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest
from sqlalchemy import func, insert, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import AuditLog, User
from mtpanel.domain import entry_points as eps
from mtpanel.domain import nodes, plans, users
from mtpanel.domain.errors import Conflict, NotFound, ValidationError, is_row_id
from mtpanel.timeutil import expiry_ts
from tests.unit.test_domain_support import (
    ACTOR,
    SECRET_A,
    START,
    audit_rows,
    make_box,
    make_clock,
    make_entry,
    make_node,
    make_plan,
    make_settings,
    make_user,
)

NOW = int(START.timestamp())
HUGE = 10**30
OVERFLOW_IDS = [HUGE, -HUGE, 2**63, 2**64, True]


def _raw_user(plan_id: int, username: str, **extra: Any) -> dict[str, Any]:
    """A ``users`` row as the importer would insert it (no domain validation)."""
    row: dict[str, Any] = {
        "username": username,
        "display_name": username,
        "is_system": False,
        "status": "active",
        "plan_id": plan_id,
        "secret": f"{abs(hash(username)) % 10**31:032x}",
        "expiry_nonstandard": False,
        "rev": 1,
        "notify_email": True,
        "notify_telegram": True,
        "created_at": NOW,
        "updated_at": NOW,
    }
    row.update(extra)
    return row


# --- is_row_id --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, True),
        (1, True),
        (2**63 - 1, True),
        (2**63, False),
        (-(2**63) - 1, False),
        (HUGE, False),
        (True, False),
        (False, False),
        (1.0, False),
        ("1", False),
        (None, False),
    ],
)
def test_is_row_id(value: object, expected: bool) -> None:
    assert is_row_id(value) is expected


# --- set_status keeps the recorded reason -----------------------------------------------------


async def test_disabling_an_already_disabled_user_keeps_the_recorded_reason(
    session: AsyncSession,
) -> None:
    user = await make_user(session, await make_plan(session))
    await users.set_status(
        session, user.id, actor=ACTOR, status="disabled", reason="payment_rejected"
    )
    before = len(await audit_rows(session))
    again = await users.set_status(session, user.id, actor=ACTOR, status="disabled")
    assert (again.status, again.disabled_reason, again.rev) == ("disabled", "payment_rejected", 2)
    assert len(await audit_rows(session)) == before  # a no-op: nothing is written
    # and the renewal flow keeps seeing why the access was cut
    assert (await users.get_user(session, user.id)).disabled_reason == "payment_rejected"


async def test_an_explicit_reason_still_replaces_the_recorded_one(session: AsyncSession) -> None:
    user = await make_user(session, await make_plan(session))
    await users.set_status(
        session, user.id, actor=ACTOR, status="disabled", reason="payment_rejected"
    )
    result = await users.set_status(
        session, user.id, actor=ACTOR, status="disabled", reason="admin"
    )
    assert (result.disabled_reason, result.rev) == ("admin", 2)


async def test_a_disabled_user_without_a_recorded_reason_gets_the_default(
    session: AsyncSession,
) -> None:
    user = await make_user(session, await make_plan(session))
    await session.execute(
        text("UPDATE users SET status = 'disabled', disabled_reason = NULL WHERE id = :i"),
        {"i": user.id},
    )
    result = await users.set_status(session, user.id, actor=ACTOR, status="disabled")
    assert result.disabled_reason == "admin"
    assert result.rev == 1  # the status did not change: nothing to tell the nodes


async def test_enable_after_a_kept_reason_still_clears_it(session: AsyncSession) -> None:
    user = await make_user(session, await make_plan(session))
    await users.set_status(session, user.id, actor=ACTOR, status="disabled", reason="abuse")
    await users.set_status(session, user.id, actor=ACTOR, status="disabled")
    result = await users.set_status(session, user.id, actor=ACTOR, status="active")
    assert (result.status, result.disabled_reason, result.rev) == ("active", None, 3)


@pytest.mark.parametrize("bad", ["because", "", ["admin"], 5])
async def test_a_bad_reason_is_a_validation_error_not_a_crash(
    session: AsyncSession, bad: object
) -> None:
    user = await make_user(session, await make_plan(session))
    with pytest.raises(ValidationError) as err:
        await users.set_status(session, user.id, actor=ACTOR, status="disabled", reason=bad)  # type: ignore[arg-type]
    assert err.value.field == "reason"


# --- get_user_by_username with case-variant rows ----------------------------------------------


async def test_get_user_by_username_survives_names_that_differ_only_by_case(
    session: AsyncSession,
) -> None:
    plan = await make_plan(session)
    # telemt user names are case-sensitive, so a legacy import can hold both
    await session.execute(insert(User), [_raw_user(plan.id, "Bob"), _raw_user(plan.id, "bob")])
    exact = await users.get_user_by_username(session, "bob")
    assert exact is not None
    assert exact.username == "bob"
    upper = await users.get_user_by_username(session, "Bob")
    assert upper is not None
    assert upper.username == "Bob"
    other = await users.get_user_by_username(session, "BOB")  # neither spelling: the oldest wins
    assert other is not None
    assert other.username == "Bob"
    assert await users.get_user_by_username(session, "nobody") is None


async def test_creating_a_third_spelling_of_an_imported_pair_is_refused(
    session: AsyncSession,
) -> None:
    plan = await make_plan(session)
    await session.execute(insert(User), [_raw_user(plan.id, "Bob"), _raw_user(plan.id, "bob")])
    with pytest.raises(Conflict) as err:
        await make_user(session, plan, "BOB")
    assert err.value.field == "username"


# --- ids beyond SQLite's integer range --------------------------------------------------------


@pytest.mark.parametrize("bad", OVERFLOW_IDS)
async def test_lookups_by_a_huge_or_boolean_id_are_not_found(
    session: AsyncSession, bad: Any
) -> None:
    plan = await make_plan(session)  # id 1: ``True == 1`` must not find it
    await make_user(session, plan)
    node = await make_node(session)
    await make_entry(session, node.id)
    now = make_clock().now()
    for call in (
        lambda: users.get_user(session, bad),
        lambda: users.get_user_row(session, bad, now=now),
        lambda: users.update_user(session, bad, actor=ACTOR, notes="x"),
        lambda: users.set_plan(session, bad, actor=ACTOR, plan_id=plan.id),
        lambda: users.set_expiry(session, bad, actor=ACTOR, expires_on=date(2027, 1, 1)),
        lambda: users.set_status(session, bad, actor=ACTOR, status="disabled"),
        lambda: users.rotate_secret(session, bad, actor=ACTOR),
        lambda: users.soft_delete_user(session, bad, actor=ACTOR),
        lambda: plans.get_plan(session, bad),
        lambda: plans.update_plan(session, bad, actor=ACTOR, name="Другое"),
        lambda: plans.deactivate_plan(session, bad, actor=ACTOR),
        lambda: plans.delete_plan(session, bad, actor=ACTOR),
        lambda: nodes.get_node(session, bad),
        lambda: nodes.update_node(session, bad, actor=ACTOR, notes="x"),
        lambda: nodes.set_api_auth(session, bad, "x" * 16, box=make_box(), actor=ACTOR),
        lambda: nodes.clear_api_auth_prev(session, bad, actor=ACTOR),
        lambda: nodes.get_api_auth(session, bad, box=make_box()),
        lambda: nodes.get_api_auth_prev(session, bad, box=make_box()),
        lambda: eps.get_entry_point(session, bad),
        lambda: eps.update_entry_point(session, bad, actor=ACTOR, label="Иная"),
        lambda: eps.retire_entry_point(session, bad, actor=ACTOR),
    ):
        with pytest.raises(NotFound):
            await call()
    # nothing was touched: only the audit rows of the setup exist
    assert {row.action for row in await audit_rows(session)} == {
        "plan.create",
        "user.create",
        "node.create",
        "entry_point.create",
    }


@pytest.mark.parametrize("bad", [HUGE, -HUGE, True])
async def test_references_by_a_huge_or_boolean_id_are_validation_errors(
    session: AsyncSession, bad: Any
) -> None:
    plan = await make_plan(session)
    user = await make_user(session, plan)
    await make_node(session)
    for call, field in (
        (
            lambda: users.create_user(
                session, actor=ACTOR, username="bob", display_name="Б", plan_id=bad
            ),
            "plan_id",
        ),
        (lambda: users.set_plan(session, user.id, actor=ACTOR, plan_id=bad), "plan_id"),
        (
            lambda: eps.create_entry_point(
                session,
                actor=ACTOR,
                node_id=bad,
                kind="direct",
                label="x",
                host="x.example.com",
                tls_domain="www.example.com",
            ),
            "node_id",
        ),
    ):
        with pytest.raises(ValidationError) as err:
            await call()
        assert err.value.field == field


async def test_filters_and_paging_with_huge_numbers_do_not_crash(session: AsyncSession) -> None:
    plan = await make_plan(session)
    await make_user(session, plan)
    node = await make_node(session)
    await make_entry(session, node.id)
    assert (await users.list_users(session, plan_id=HUGE, now=NOW)).total == 0
    assert (await users.list_users(session, plan_id=-HUGE, now=NOW)).items == []
    with pytest.raises(ValidationError) as err:
        await users.list_users(session, offset=HUGE, now=NOW)
    assert err.value.field == "offset"
    assert await eps.list_entry_points(session, node_id=HUGE) == []


# --- the "expiring within N days" window ------------------------------------------------------


async def test_the_expiring_window_covers_the_whole_last_moscow_day(session: AsyncSession) -> None:
    plan = await make_plan(session)
    last_day = date(2026, 10, 14)  # NOW is 7 October: day 7
    cut = expiry_ts(last_day)  # 23:59:00 MSK
    await session.execute(
        insert(User),
        [
            _raw_user(plan.id, "standard", expires_at=cut),
            _raw_user(plan.id, "late", expires_at=cut + 30, expiry_nonstandard=True),  # 23:59:30
            _raw_user(plan.id, "lastsec", expires_at=cut + 59, expiry_nonstandard=True),  # 23:59:59
            _raw_user(plan.id, "midnight", expires_at=cut + 60, expiry_nonstandard=True),  # day 8
            _raw_user(plan.id, "early", expires_at=cut - 20 * 3600, expiry_nonstandard=True),
        ],
    )

    async def within(days: int) -> list[str]:
        page = await users.list_users(session, expiring_within_days=days, sort="id", now=NOW)
        return [row.username for row in page.items]

    assert await within(7) == ["standard", "late", "lastsec", "early"]
    assert await within(6) == []
    assert await within(8) == ["standard", "late", "lastsec", "midnight", "early"]
    counts = await users.counts_summary(session, NOW)
    assert counts["expiring_7d"] == 4  # the same window as the list filter
    assert counts["total"] == 5


async def test_the_window_edges_of_today(session: AsyncSession) -> None:
    plan = await make_plan(session)
    today_cut = expiry_ts(date(2026, 10, 7))
    await session.execute(
        insert(User),
        [
            _raw_user(plan.id, "ending", expires_at=today_cut + 59, expiry_nonstandard=True),
            _raw_user(plan.id, "tomorrow", expires_at=today_cut + 60, expiry_nonstandard=True),
            _raw_user(plan.id, "past", expires_at=NOW - 1, expiry_nonstandard=True),
            _raw_user(plan.id, "nowexact", expires_at=NOW, expiry_nonstandard=True),
        ],
    )
    page = await users.list_users(session, expiring_within_days=0, sort="id", now=NOW)
    assert [row.username for row in page.items] == ["ending"]  # not expired yet, and today


# --- links of a removed node ------------------------------------------------------------------


async def test_links_leave_out_entry_points_of_a_removed_node(session: AsyncSession) -> None:
    plan = await make_plan(session)
    kept = await make_node(session, name="node-a", awg_ip="10.66.0.11")
    gone = await make_node(session, name="node-b", awg_ip="10.66.0.12")
    paused = await make_node(session, name="node-c", awg_ip="10.66.0.13")
    await make_entry(session, kept.id, host="a.example.com", label="A")
    await make_entry(session, gone.id, host="b.example.com", label="B")
    await make_entry(session, paused.id, host="c.example.com", label="C")
    user = await make_user(session, plan, "alice", secret=SECRET_A)
    await session.execute(text("UPDATE nodes SET status='removed' WHERE id=:i"), {"i": gone.id})
    await session.execute(text("UPDATE nodes SET status='paused' WHERE id=:i"), {"i": paused.id})

    labels = [link.label for link in await users.links_for_user(session, user)]
    assert labels == ["A", "C"]  # paused nodes keep serving: their links stay
    assert [link.label for link in await eps.preview_links(session)] == ["A", "C"]
    assert [e.label for e in await eps.list_link_entry_points(session)] == ["A", "C"]
    # the entry point itself is still listed for the admin until somebody retires it
    assert [row.label for row in await eps.list_entry_points(session)] == ["A", "B", "C"]


# --- e-mail addresses -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "good",
    [
        "alice@example.com",
        "first.last+tag@example.co.uk",
        "a_b-c@sub.example.org",
        "user@почта.рф",
        "имя@example.com",
        "o'neil@example.com",
    ],
)
async def test_ordinary_addresses_are_accepted(session: AsyncSession, good: str) -> None:
    user = await make_user(session, await make_plan(session), email=good)
    assert user.email == good


@pytest.mark.parametrize(
    "bad",
    [
        "a,b@example.com",  # two recipients in a To: header
        "a;b@example.com",
        "x@example.com,y@example.org",
        "a@example.com;b",
        "<a@example.com>",
        "Alice <a@example.com>",
        "a@exam<ple.com",
        '"a"@example.com',
        "(c)a@example.com",
        "a[b]@example.com",
        "a\\b@example.com",
        "a:b@example.com",
        "a@b@example.com",
        "a b@example.com",
        "a@example.com\nBcc: x@example.org",
    ],
)
async def test_addresses_that_would_split_or_restructure_a_header_are_refused(
    session: AsyncSession, bad: str
) -> None:
    plan = await make_plan(session)
    with pytest.raises(ValidationError) as err:
        await make_user(session, plan, email=bad)
    assert err.value.field == "email"
    user = await make_user(session, plan, "carol")
    with pytest.raises(ValidationError):
        await users.update_user(session, user.id, actor=ACTOR, email=bad)


# --- the node credential goes into a TOML string ----------------------------------------------


@pytest.mark.parametrize("bad", ['abc"def-12345', "abc\\def-12345", '"' * 8, "\\" * 8])
async def test_a_credential_that_would_break_the_toml_string_is_refused(
    session: AsyncSession, bad: str
) -> None:
    node = await make_node(session)
    with pytest.raises(ValidationError) as err:
        await nodes.set_api_auth(session, node.id, bad, box=make_box(), actor=ACTOR)
    assert err.value.field == "api_auth"
    with pytest.raises(ValidationError):
        await nodes.create_node(
            session,
            actor=ACTOR,
            name="node-b",
            public_ipv4="1.1.1.1",
            awg_ip="10.66.0.12",
            tls_domain="www.example.com",
            api_auth=bad,
            box=make_box(),
            settings=make_settings(),
        )
    assert (await nodes.get_node(session, node.id)).has_api_auth is False
    assert await nodes.get_node_by_name(session, "node-b") is None
    assert bad not in " ".join(
        f"{row.summary} {row.diff_json}" for row in await audit_rows(session)
    )


async def test_the_failed_calls_above_left_no_audit_row(session: AsyncSession) -> None:
    node = await make_node(session)
    before = (await session.execute(select(func.count()).select_from(AuditLog))).scalar_one()
    with pytest.raises(ValidationError):
        await nodes.set_api_auth(session, node.id, 'bad"value-1234', box=make_box(), actor=ACTOR)
    after = (await session.execute(select(func.count()).select_from(AuditLog))).scalar_one()
    assert before == after


# --- wrongly typed input is a validation error, never a TypeError -----------------------------


@pytest.mark.parametrize("bad", [None, 7, ["alice"], b"alice", 1.5])
async def test_lookups_by_name_with_a_non_string_find_nothing(
    session: AsyncSession, bad: Any
) -> None:
    await make_user(session, await make_plan(session))
    await make_node(session)
    assert await users.get_user_by_username(session, bad) is None
    assert await plans.get_plan_by_code(session, bad) is None
    assert await nodes.get_node_by_name(session, bad) is None


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"limit": None}, "limit"),
        ({"limit": "5"}, "limit"),
        ({"limit": True}, "limit"),
        ({"limit": [1]}, "limit"),
        ({"offset": "0"}, "offset"),
        ({"offset": None}, "offset"),
        ({"expiring_within_days": "7"}, "expiring_within_days"),
        ({"expiring_within_days": True}, "expiring_within_days"),
        ({"expiring_within_days": [7]}, "expiring_within_days"),
        ({"q": 5}, "q"),
        ({"q": ["a"]}, "q"),
        ({"category": 5}, "category"),
        ({"category": ["a"]}, "category"),
        ({"status": ["active"]}, "status"),
        ({"status": {"a": 1}}, "status"),
        ({"sort": ["id"]}, "sort"),
        ({"sort": None}, "sort"),
    ],
)
async def test_list_users_refuses_wrongly_typed_arguments(
    session: AsyncSession, kwargs: dict[str, Any], field: str
) -> None:
    with pytest.raises(ValidationError) as err:
        await users.list_users(session, now=NOW, **kwargs)
    assert err.value.field == field


@pytest.mark.parametrize("bad", [["paid"], {"a": 1}, 5, None])
async def test_enum_fields_with_unhashable_or_wrong_values_are_validation_errors(
    session: AsyncSession, bad: Any
) -> None:
    plan = await make_plan(session)
    node = await make_node(session)
    entry = await make_entry(session, node.id)
    for call, field in (
        (lambda: plans.create_plan(session, actor=ACTOR, code="z", name="Z", kind=bad), "kind"),
        (lambda: plans.update_plan(session, plan.id, actor=ACTOR, kind=bad), "kind"),
        (lambda: eps.update_entry_point(session, entry.id, actor=ACTOR, kind=bad), "kind"),
        (
            lambda: nodes.create_node(
                session,
                actor=ACTOR,
                name="node-b",
                public_ipv4="1.1.1.1",
                awg_ip="10.66.0.12",
                tls_domain="www.example.com",
                layout=bad,
                settings=make_settings(),
            ),
            "layout",
        ),
    ):
        with pytest.raises(ValidationError) as err:
            await call()
        assert err.value.field == field
    if bad is not None:
        with pytest.raises(ValidationError) as err2:
            await plans.update_plan(session, plan.id, actor=ACTOR, period_unit=bad)
        assert err2.value.field == "period_unit"


@pytest.mark.parametrize(
    "bad", [None, 5, "1,2", b"12", [None], ["1"], [1.5], [True], [HUGE], [[1]]]
)
async def test_reorder_refuses_a_malformed_list_of_ids(session: AsyncSession, bad: Any) -> None:
    node = await make_node(session)
    await make_entry(session, node.id, host="a.example.com")
    with pytest.raises(ValidationError) as err:
        await eps.reorder_entry_points(session, actor=ACTOR, ordered_ids=bad)
    assert err.value.field == "ordered_ids"


async def test_sync_rows_ignore_ids_that_cannot_exist(session: AsyncSession) -> None:
    plan = await make_plan(session)
    user = await make_user(session, plan)
    node = await make_node(session)
    assert await nodes.ensure_node_user_states(session, user_ids=[HUGE, -HUGE]) == 0
    assert await nodes.ensure_node_user_states(session, node_ids=[HUGE]) == 0
    await session.execute(text("DELETE FROM node_user_state"))
    assert await nodes.ensure_node_user_states(session, user_ids=[HUGE, user.id]) == 1
    assert await nodes.ensure_node_user_states(session, node_ids=[node.id, HUGE]) == 0
