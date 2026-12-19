"""``domain.users``: creation, edits, the rev-bump rules, status, expiry, secrets, links."""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable
from datetime import date, datetime

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, NodeUserState, Plan, SubscriptionPeriod, User
from mtpanel.domain import entry_points as eps
from mtpanel.domain import users
from mtpanel.domain.errors import Conflict, Forbidden, NotFound, ValidationError
from mtpanel.links import is_valid_secret
from mtpanel.timeutil import FakeClock, expiry_ts
from tests.unit.test_domain_support import (
    ACTOR,
    SECRET_A,
    SECRET_B,
    SECRET_C,
    START,
    audit_rows,
    audit_text,
    make_clock,
    make_entry,
    make_node,
    make_plan,
    make_user,
)

SessionMaker = async_sessionmaker[AsyncSession]


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
async def plan(session: AsyncSession) -> Plan:
    return await make_plan(session)


@pytest.fixture
async def other_plan(session: AsyncSession) -> Plan:
    return await make_plan(session, code="free-1", name="Бесплатный", kind="free", devices=None)


@pytest.fixture
async def user(session: AsyncSession, plan: Plan) -> User:
    return await make_user(session, plan, "alice", expires_on=date(2026, 11, 7))


async def make_system_user(session: AsyncSession) -> User:
    system = User(
        username="_probe",
        display_name="probe",
        is_system=True,
        status="active",
        plan_id=None,
        secret=SECRET_C,
        rev=1,
        expiry_nonstandard=False,
        notify_email=False,
        notify_telegram=False,
        created_at=1,
        updated_at=1,
    )
    session.add(system)
    await session.flush()
    return system


# --- create_user ----------------------------------------------------------------------------


async def test_create_user_sets_every_field(
    session: AsyncSession, plan: Plan, clock: FakeClock
) -> None:
    user = await users.create_user(
        session,
        actor=ACTOR,
        username="alice",
        display_name="Алиса Иванова",
        plan_id=plan.id,
        expires_on=date(2026, 11, 7),
        email="alice@example.com",
        category="друзья",
        notes="знакомая\nпо работе",
        devices_override=5,
        clock=clock,
    )
    assert user.id is not None
    assert user.username == "alice"
    assert user.display_name == "Алиса Иванова"
    assert is_valid_secret(user.secret)
    assert user.secret == user.secret.lower()
    assert user.status == "active"
    assert user.disabled_reason is None
    assert user.is_system is False
    assert user.plan_id == plan.id
    assert user.expires_at == expiry_ts(date(2026, 11, 7))
    assert user.expiry_nonstandard is False
    assert user.expiry_applied_at is None
    assert user.rev == 1
    assert user.email == "alice@example.com"
    assert user.category == "друзья"
    assert user.notes == "знакомая\nпо работе"
    assert user.devices_override == 5
    assert user.notify_email is True
    assert user.notify_telegram is True
    assert user.created_at == user.updated_at == clock.now()
    assert user.deleted_at is None
    assert user.secret_rotated_at is None


async def test_create_user_without_expiry_and_with_minimal_fields(
    session: AsyncSession, plan: Plan
) -> None:
    user = await make_user(session, plan, "bob")
    assert user.expires_at is None
    assert user.email is None
    assert user.category is None
    assert user.notes is None
    assert user.devices_override is None


async def test_generated_secrets_are_distinct(session: AsyncSession, plan: Plan) -> None:
    first = await make_user(session, plan, "u1")
    second = await make_user(session, plan, "u2")
    assert first.secret != second.secret


async def test_create_user_writes_the_period_row(
    session: AsyncSession, plan: Plan, clock: FakeClock
) -> None:
    user = await make_user(session, plan, "alice", expires_on=date(2026, 11, 7))
    period = (await session.scalars(select(SubscriptionPeriod))).one()
    assert period.user_id == user.id
    assert period.source == "admin"
    assert period.prev_plan_id is None
    assert period.new_plan_id == plan.id
    assert period.prev_expires_at is None
    assert period.new_expires_at == expiry_ts(date(2026, 11, 7))
    assert period.base_date == "2026-10-07"  # the Moscow day of "now"
    assert period.payment_id is None
    assert period.created_by == ACTOR
    assert period.created_at == clock.now()
    assert period.rolled_back_at is None


async def test_create_user_audit_row_has_a_fingerprint_and_no_secret(
    session: AsyncSession, plan: Plan, clock: FakeClock
) -> None:
    user = await users.create_user(
        session,
        actor=ACTOR,
        username="alice",
        display_name="Алиса",
        plan_id=plan.id,
        secret=SECRET_A.upper(),
        clock=clock,
    )
    (row,) = await audit_rows(session, "user.create")
    assert row.actor == ACTOR
    assert row.entity_type == "user"
    assert row.entity_id == user.id
    assert row.at == clock.now()
    diff = json.loads(row.diff_json or "")
    assert diff["secret_fp"] == secret_fingerprint(SECRET_A)
    assert diff["rev"] == 1
    text_all = await audit_text(session)
    assert SECRET_A not in text_all
    assert SECRET_A.upper() not in text_all


async def test_create_user_accepts_a_given_secret_and_lowercases_it(
    session: AsyncSession, plan: Plan
) -> None:
    user = await make_user(session, plan, "alice", secret=f"  {SECRET_A.upper()}\n")
    assert user.secret == SECRET_A  # edge whitespace (a pasted newline) is dropped, never stored


@pytest.mark.parametrize(
    "bad_secret",
    [
        "",
        "abc",
        "g" * 32,
        "0" * 31,
        "0" * 33,
        SECRET_A[:16] + "\n" + SECRET_A[16:],  # a newline inside would corrupt the link
        SECRET_A + "00",
        "ee" + SECRET_A,
        "00112233 4455667788 99aabbccddeeff",
        123,
    ],
)
async def test_create_user_refuses_a_malformed_secret(
    session: AsyncSession, plan: Plan, bad_secret: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await make_user(session, plan, "alice", secret=bad_secret)
    assert err.value.field == "secret"


async def test_create_user_refuses_a_secret_used_by_another_user(
    session: AsyncSession, plan: Plan
) -> None:
    await make_user(session, plan, "alice", secret=SECRET_A)
    with pytest.raises(Conflict) as err:
        await make_user(session, plan, "bob", secret=SECRET_A.upper())
    assert err.value.field == "secret"


async def test_create_user_refuses_a_secret_of_a_deleted_user(
    session: AsyncSession, plan: Plan
) -> None:
    gone = await make_user(session, plan, "alice", secret=SECRET_A)
    await users.soft_delete_user(session, gone.id, actor=ACTOR)
    with pytest.raises(Conflict):
        await make_user(session, plan, "bob", secret=SECRET_A)


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        "a b",
        "имя",
        "x" * 65,
        "a/b",
        "a@b",
        "a:b",
        "ab\x00",
        "a\nb",
        None,
        5,
        "_probe",
        "_PROBE",
    ],
)
async def test_create_user_refuses_a_bad_username(
    session: AsyncSession, plan: Plan, bad_name: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await users.create_user(
            session,
            actor=ACTOR,
            username=bad_name,  # type: ignore[arg-type]
            display_name="X",
            plan_id=plan.id,
            clock=make_clock(),
        )
    assert err.value.field == "username"
    assert (await session.scalar(select(func.count(User.id)))) == 0


@pytest.mark.parametrize("name", ["a", "A_b.c-d", "x" * 64, "user.name", "123", "-x", ".x"])
async def test_create_user_accepts_every_legal_username(
    session: AsyncSession, plan: Plan, name: str
) -> None:
    assert (await make_user(session, plan, name)).username == name


async def test_username_is_stripped_before_validation(session: AsyncSession, plan: Plan) -> None:
    assert (await make_user(session, plan, "  carol\n")).username == "carol"


async def test_username_uniqueness_ignores_case(session: AsyncSession, plan: Plan) -> None:
    await make_user(session, plan, "Alice")
    for clash in ("alice", "ALICE", "Alice"):
        with pytest.raises(Conflict) as err:
            await make_user(session, plan, clash)
        assert err.value.field == "username"


async def test_a_deleted_users_name_is_never_reused(session: AsyncSession, plan: Plan) -> None:
    user = await make_user(session, plan, "alice")
    await users.soft_delete_user(session, user.id, actor=ACTOR)
    for clash in ("alice", "Alice"):
        with pytest.raises(Conflict, match="удалённому") as err:
            await make_user(session, plan, clash)
        assert err.value.field == "username"


async def test_username_race_is_mapped_to_conflict_and_the_session_survives(
    session: AsyncSession, plan: Plan, monkeypatch: pytest.MonkeyPatch
) -> None:
    await make_user(session, plan, "alice")

    async def no_precheck(_session: AsyncSession, _username: str) -> None:
        return None

    monkeypatch.setattr(users, "_ensure_username_free", no_precheck)
    with pytest.raises(Conflict, match="уже есть") as err:
        await make_user(session, plan, "alice")
    assert err.value.field == "username"
    # the doomed row is not left pending: the session still works
    assert (await make_user(session, plan, "bob")).username == "bob"
    assert (await session.scalar(select(func.count(User.id)))) == 2


async def test_create_user_requires_an_existing_active_plan(
    session: AsyncSession, plan: Plan
) -> None:
    for bad in (0, 9999, None, True, "1"):
        with pytest.raises(ValidationError) as err:
            await users.create_user(
                session,
                actor=ACTOR,
                username="alice",
                display_name="A",
                plan_id=bad,  # type: ignore[arg-type]
                clock=make_clock(),
            )
        assert err.value.field == "plan_id"
    plan.is_active = False
    await session.flush()
    with pytest.raises(ValidationError, match="отключён") as err2:
        await make_user(session, plan, "alice")
    assert err2.value.field == "plan_id"


async def test_create_user_can_use_the_system_import_plan(session: AsyncSession) -> None:
    from mtpanel.db.seed import ensure_system_plans

    imported = (await ensure_system_plans(session, now=1))["import"]
    user = await make_user(session, imported, "alice")
    assert user.plan_id == imported.id


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"display_name": ""}, "display_name"),
        ({"display_name": "   "}, "display_name"),
        ({"display_name": "x" * 201}, "display_name"),
        ({"display_name": "a\x00b"}, "display_name"),
        ({"email": "no-at-sign"}, "email"),
        ({"email": "a b@example.com"}, "email"),
        ({"email": "a@b"}, "email"),
        ({"email": "a@@b.c"}, "email"),
        ({"email": "x" * 250 + "@a.bc"}, "email"),
        ({"category": "x" * 65}, "category"),
        ({"notes": "x" * 4001}, "notes"),
        ({"devices_override": 0}, "devices_override"),
        ({"devices_override": -1}, "devices_override"),
        ({"devices_override": 1001}, "devices_override"),
        ({"devices_override": True}, "devices_override"),
        ({"devices_override": "3"}, "devices_override"),
        ({"expires_on": datetime(2026, 11, 7, 12, 0)}, "expires_on"),
        ({"expires_on": date(1999, 12, 31)}, "expires_on"),
        ({"expires_on": date(2101, 1, 1)}, "expires_on"),
        ({"expires_on": "2026-11-07"}, "expires_on"),
    ],
)
async def test_create_user_validates_each_field(
    session: AsyncSession, plan: Plan, kwargs: dict[str, object], field: str
) -> None:
    params: dict[str, object] = {"display_name": "Алиса"}
    params.update(kwargs)
    with pytest.raises(ValidationError) as err:
        await users.create_user(
            session,
            actor=ACTOR,
            username="alice",
            plan_id=plan.id,
            clock=make_clock(),
            **params,  # type: ignore[arg-type]
        )
    assert err.value.field == field
    assert (await session.scalar(select(func.count(User.id)))) == 0
    assert (await session.scalar(select(func.count(AuditLog.id)))) == 1  # only the plan's audit


async def test_blank_optional_fields_become_none(session: AsyncSession, plan: Plan) -> None:
    user = await make_user(session, plan, "alice", email="  ", category="", notes=" \n ")
    assert (user.email, user.category, user.notes) == (None, None, None)


async def test_create_user_creates_sync_rows_for_live_nodes_only(
    session: AsyncSession, plan: Plan
) -> None:
    live = await make_node(session, name="node-a", awg_ip="10.66.0.11")
    gone = await make_node(session, name="node-b", awg_ip="10.66.0.12")
    await session.execute(text("UPDATE nodes SET status='removed' WHERE id=:i"), {"i": gone.id})
    user = await make_user(session, plan, "alice")
    states = (await session.scalars(select(NodeUserState))).all()
    assert [(s.node_id, s.user_id, s.applied_rev) for s in states] == [(live.id, user.id, 0)]


async def test_create_user_uses_the_wall_clock_when_none_is_injected(
    session: AsyncSession, plan: Plan
) -> None:
    before = int(time.time())
    user = await users.create_user(
        session, actor=ACTOR, username="alice", display_name="A", plan_id=plan.id
    )
    assert before <= user.created_at <= int(time.time()) + 1


async def test_create_user_neither_commits_nor_survives_a_rollback(
    sessionmaker: SessionMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        plan = await make_plan(s)
        plan_id = plan.id

    async def create_then_fail() -> None:
        async with write_tx(sessionmaker) as s:
            await users.create_user(
                s,
                actor=ACTOR,
                username="alice",
                display_name="A",
                plan_id=plan_id,
                clock=make_clock(),
            )
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await create_then_fail()
    async with read_session(sessionmaker) as s:
        assert (await s.scalar(select(func.count(User.id)))) == 0
        assert (await s.scalar(select(func.count(SubscriptionPeriod.id)))) == 0
        assert (
            await s.scalar(select(func.count(AuditLog.id)).where(AuditLog.action == "user.create"))
        ) == 0


async def test_create_user_is_visible_after_the_callers_commit(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        plan = await make_plan(s)
        await users.create_user(
            s, actor=ACTOR, username="alice", display_name="A", plan_id=plan.id, clock=make_clock()
        )
    async with read_session(sessionmaker) as s:
        fetched = await users.get_user_by_username(s, "ALICE")
        assert fetched is not None
        assert fetched.username == "alice"


# --- get_user / get_user_by_username --------------------------------------------------------


async def test_get_user_and_lookup_by_name(session: AsyncSession, user: User) -> None:
    assert (await users.get_user(session, user.id)).username == "alice"
    assert (await users.get_user_by_username(session, "ALICE")) is not None
    assert (await users.get_user_by_username(session, "nobody")) is None
    with pytest.raises(NotFound):
        await users.get_user(session, 424242)


async def test_get_user_by_username_finds_deleted_users(session: AsyncSession, user: User) -> None:
    await users.soft_delete_user(session, user.id, actor=ACTOR)
    found = await users.get_user_by_username(session, "alice")
    assert found is not None
    assert found.status == "deleted"


async def test_get_user_row_has_plan_data_and_no_secret(
    session: AsyncSession, plan: Plan, user: User
) -> None:
    now = make_clock().now()
    row = await users.get_user_row(session, user.id, now=now)
    assert row.plan_name == plan.name
    assert row.plan_kind == "paid"
    assert row.allowed_devices == 3
    assert row.days_left == 31
    assert not hasattr(row, "secret")
    with pytest.raises(NotFound):
        await users.get_user_row(session, 424242, now=now)


# --- update_user ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("display_name", "Новое имя"),
        ("email", "new@example.com"),
        ("notify_email", False),
        ("notify_telegram", False),
        ("category", "работа"),
        ("notes", "что-то важное"),
        ("devices_override", 7),
    ],
)
async def test_update_user_changes_the_field_without_bumping_rev(
    session: AsyncSession, user: User, field: str, value: object
) -> None:
    later = FakeClock(START.timestamp() + 600)
    result = await users.update_user(session, user.id, actor=ACTOR, clock=later, **{field: value})
    assert getattr(result, field) == value
    assert result.rev == 1
    assert result.updated_at == later.now()
    (row,) = await audit_rows(session, "user.update")
    diff = json.loads(row.diff_json or "")
    assert set(diff) == {field}
    assert diff[field]["to"] == value
    assert row.entity_id == user.id


async def test_update_user_applies_several_fields_in_one_audit_row(
    session: AsyncSession, user: User
) -> None:
    await users.update_user(
        session, user.id, actor=ACTOR, display_name="Новое", category="работа", email="a@b.cd"
    )
    (row,) = await audit_rows(session, "user.update")
    assert set(json.loads(row.diff_json or "")) == {"display_name", "category", "email"}


async def test_update_user_can_clear_nullable_fields(session: AsyncSession, plan: Plan) -> None:
    user = await make_user(
        session, plan, "alice", email="a@b.cd", category="x", notes="n", devices_override=2
    )
    result = await users.update_user(
        session, user.id, actor=ACTOR, email=None, category="", notes=None, devices_override=None
    )
    assert (result.email, result.category, result.notes, result.devices_override) == (
        None,
        None,
        None,
        None,
    )


async def test_update_user_with_the_same_values_is_a_no_op(
    session: AsyncSession, user: User
) -> None:
    before = (user.updated_at, user.rev)
    result = await users.update_user(
        session,
        user.id,
        actor=ACTOR,
        clock=FakeClock(START.timestamp() + 999),
        display_name=user.display_name,
        notify_email=True,
    )
    assert (result.updated_at, result.rev) == before
    assert await audit_rows(session, "user.update") == []


async def test_update_user_with_no_fields_is_a_no_op(session: AsyncSession, user: User) -> None:
    await users.update_user(session, user.id, actor=ACTOR)
    assert await audit_rows(session, "user.update") == []


@pytest.mark.parametrize(
    "field",
    [
        "username",
        "secret",
        "status",
        "disabled_reason",
        "expires_at",
        "expiry_nonstandard",
        "expiry_applied_at",
        "plan_id",
        "rev",
        "is_system",
        "id",
        "deleted_at",
        "created_at",
        "nonsense",
    ],
)
async def test_update_user_refuses_fields_that_have_their_own_function(
    session: AsyncSession, user: User, field: str
) -> None:
    with pytest.raises(ValidationError) as err:
        await users.update_user(session, user.id, actor=ACTOR, **{field: 1})
    assert err.value.field == field
    fresh = await users.get_user(session, user.id)
    assert (fresh.username, fresh.rev, fresh.status) == ("alice", 1, "active")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("display_name", None),
        ("display_name", "  "),
        ("email", "broken"),
        ("notify_email", "yes"),
        ("notify_telegram", 1),
        ("devices_override", 0),
        ("category", 5),
    ],
)
async def test_update_user_validates_values(
    session: AsyncSession, user: User, field: str, value: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await users.update_user(session, user.id, actor=ACTOR, **{field: value})
    assert err.value.field == field


async def test_update_user_rereads_the_row_instead_of_trusting_the_identity_map(
    session: AsyncSession, user: User
) -> None:
    await session.execute(
        text("UPDATE users SET display_name = 'Другое' WHERE id = :i"), {"i": user.id}
    )
    # the session still holds the object with the old name; asking for it again is a real change
    result = await users.update_user(session, user.id, actor=ACTOR, display_name="Alice")
    assert result.display_name == "Alice"
    stored = (
        await session.execute(text("SELECT display_name FROM users WHERE id = :i"), {"i": user.id})
    ).scalar_one()
    assert stored == "Alice"


async def test_update_user_missing_user(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await users.update_user(session, 424242, actor=ACTOR, notes="x")


# --- set_plan -------------------------------------------------------------------------------


async def test_set_plan_moves_the_user_and_records_history_without_bumping_rev(
    session: AsyncSession, user: User, plan: Plan, other_plan: Plan
) -> None:
    later = FakeClock(START.timestamp() + 60)
    result = await users.set_plan(
        session,
        user.id,
        actor=ACTOR,
        plan_id=other_plan.id,
        comment="перевели на бесплатный",
        clock=later,
    )
    assert result.plan_id == other_plan.id
    assert result.rev == 1
    assert result.expires_at == user.expires_at
    periods = (
        await session.scalars(select(SubscriptionPeriod).order_by(SubscriptionPeriod.id))
    ).all()
    assert [p.source for p in periods] == ["admin", "admin_edit"]
    change = periods[1]
    assert (change.prev_plan_id, change.new_plan_id) == (plan.id, other_plan.id)
    assert change.prev_expires_at == change.new_expires_at == user.expires_at
    assert change.comment == "перевели на бесплатный"
    assert change.created_by == ACTOR
    (row,) = await audit_rows(session, "user.plan")
    assert json.loads(row.diff_json or "") == {"plan_id": {"from": plan.id, "to": other_plan.id}}


async def test_set_plan_to_the_current_plan_is_a_no_op(
    session: AsyncSession, user: User, plan: Plan
) -> None:
    await users.set_plan(session, user.id, actor=ACTOR, plan_id=plan.id)
    assert (await session.scalar(select(func.count(SubscriptionPeriod.id)))) == 1
    assert await audit_rows(session, "user.plan") == []


async def test_set_plan_refuses_a_missing_or_inactive_plan(
    session: AsyncSession, user: User, other_plan: Plan
) -> None:
    with pytest.raises(ValidationError, match="не найден") as err:
        await users.set_plan(session, user.id, actor=ACTOR, plan_id=9999)
    assert err.value.field == "plan_id"
    other_plan.is_active = False
    await session.flush()
    with pytest.raises(ValidationError, match="отключён"):
        await users.set_plan(session, user.id, actor=ACTOR, plan_id=other_plan.id)


async def test_a_user_may_keep_a_plan_that_was_deactivated(
    session: AsyncSession, user: User, plan: Plan
) -> None:
    plan.is_active = False
    await session.flush()
    await users.update_user(session, user.id, actor=ACTOR, notes="ok")
    await users.set_plan(session, user.id, actor=ACTOR, plan_id=plan.id)  # same plan: no-op


# --- set_expiry -----------------------------------------------------------------------------


async def test_set_expiry_bumps_rev_and_writes_history(
    session: AsyncSession, user: User, plan: Plan
) -> None:
    old = user.expires_at
    later = FakeClock(START.timestamp() + 60)
    result = await users.set_expiry(
        session, user.id, actor=ACTOR, expires_on=date(2026, 12, 25), comment="подарок", clock=later
    )
    assert result.expires_at == expiry_ts(date(2026, 12, 25))
    assert result.rev == 2
    assert result.expiry_nonstandard is False
    assert result.updated_at == later.now()
    period = (
        await session.scalars(select(SubscriptionPeriod).order_by(SubscriptionPeriod.id.desc()))
    ).first()
    assert period is not None
    assert period.source == "admin_edit"
    assert (period.prev_expires_at, period.new_expires_at) == (old, expiry_ts(date(2026, 12, 25)))
    assert (period.prev_plan_id, period.new_plan_id) == (plan.id, plan.id)
    assert period.base_date == "2026-11-07"  # the date it was counted from: the old expiry
    assert period.comment == "подарок"
    (row,) = await audit_rows(session, "user.expiry")
    diff = json.loads(row.diff_json or "")
    assert diff["expires_at"] == {"from": old, "to": expiry_ts(date(2026, 12, 25))}


async def test_set_expiry_to_none_removes_the_expiry(session: AsyncSession, user: User) -> None:
    result = await users.set_expiry(session, user.id, actor=ACTOR, expires_on=None)
    assert result.expires_at is None
    assert result.rev == 2
    period = (
        await session.scalars(select(SubscriptionPeriod).order_by(SubscriptionPeriod.id.desc()))
    ).first()
    assert period is not None
    assert period.new_expires_at is None


async def test_set_expiry_from_none_uses_today_as_the_base_date(
    session: AsyncSession, plan: Plan
) -> None:
    user = await make_user(session, plan, "bob")
    await users.set_expiry(
        session, user.id, actor=ACTOR, expires_on=date(2026, 12, 1), clock=make_clock()
    )
    period = (
        await session.scalars(select(SubscriptionPeriod).order_by(SubscriptionPeriod.id.desc()))
    ).first()
    assert period is not None
    assert (period.prev_expires_at, period.base_date) == (None, "2026-10-07")


async def test_set_expiry_with_the_same_date_is_a_no_op(session: AsyncSession, user: User) -> None:
    result = await users.set_expiry(session, user.id, actor=ACTOR, expires_on=date(2026, 11, 7))
    assert result.rev == 1
    assert (await session.scalar(select(func.count(SubscriptionPeriod.id)))) == 1
    assert await audit_rows(session, "user.expiry") == []


async def test_set_expiry_accepts_past_dates(session: AsyncSession, user: User) -> None:
    result = await users.set_expiry(session, user.id, actor=ACTOR, expires_on=date(2026, 1, 1))
    assert result.expires_at == expiry_ts(date(2026, 1, 1))
    assert result.rev == 2


@pytest.mark.parametrize(
    "bad",
    [datetime(2026, 12, 1, 10, 0), "2026-12-01", date(1999, 1, 1), date(2200, 1, 1), 20261201],
)
async def test_set_expiry_refuses_bad_values(
    session: AsyncSession, user: User, bad: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await users.set_expiry(session, user.id, actor=ACTOR, expires_on=bad)  # type: ignore[arg-type]
    assert err.value.field == "expires_on"
    assert (await users.get_user(session, user.id)).rev == 1


async def test_set_expiry_normalises_a_nonstandard_imported_moment(
    session: AsyncSession, user: User
) -> None:
    odd = expiry_ts(date(2026, 11, 7)) - 17 * 3600 - 41 * 60  # 06:18 MSK, not 23:59
    await session.execute(
        text("UPDATE users SET expires_at = :e, expiry_nonstandard = 1 WHERE id = :i"),
        {"e": odd, "i": user.id},
    )
    await session.refresh(user)
    result = await users.set_expiry(session, user.id, actor=ACTOR, expires_on=date(2026, 11, 7))
    assert result.expires_at == expiry_ts(date(2026, 11, 7))
    assert result.expiry_nonstandard is False
    assert result.rev == 2
    period = (
        await session.scalars(select(SubscriptionPeriod).order_by(SubscriptionPeriod.id.desc()))
    ).first()
    assert period is not None
    assert period.comment == "Нормализация срока до 23:59 МСК"
    assert period.prev_expires_at == odd


async def test_clearing_a_stale_nonstandard_flag_does_not_bump_rev(
    session: AsyncSession, user: User
) -> None:
    await session.execute(
        text("UPDATE users SET expiry_nonstandard = 1 WHERE id = :i"), {"i": user.id}
    )
    await session.refresh(user)
    result = await users.set_expiry(session, user.id, actor=ACTOR, expires_on=date(2026, 11, 7))
    assert result.expiry_nonstandard is False
    assert result.rev == 1  # the instant did not change: nothing to tell the nodes


async def test_set_expiry_leaves_the_workers_expiry_applied_at_alone(
    session: AsyncSession, user: User
) -> None:
    await session.execute(
        text("UPDATE users SET expiry_applied_at = 12345 WHERE id = :i"), {"i": user.id}
    )
    result = await users.set_expiry(session, user.id, actor=ACTOR, expires_on=date(2027, 1, 1))
    assert result.expiry_applied_at == 12345


# --- set_status -----------------------------------------------------------------------------


async def test_disable_defaults_to_the_admin_reason_and_bumps_rev(
    session: AsyncSession, user: User
) -> None:
    result = await users.set_status(session, user.id, actor=ACTOR, status="disabled")
    assert (result.status, result.disabled_reason, result.rev) == ("disabled", "admin", 2)
    (row,) = await audit_rows(session, "user.disable")
    diff = json.loads(row.diff_json or "")
    assert diff["status"] == {"from": "active", "to": "disabled"}
    assert diff["disabled_reason"] == {"from": None, "to": "admin"}


@pytest.mark.parametrize("reason", ["admin", "payment_rejected", "abuse"])
async def test_disable_with_each_reason(session: AsyncSession, user: User, reason: str) -> None:
    result = await users.set_status(session, user.id, actor=ACTOR, status="disabled", reason=reason)
    assert result.disabled_reason == reason


async def test_enable_clears_the_reason_and_bumps_rev(session: AsyncSession, user: User) -> None:
    await users.set_status(session, user.id, actor=ACTOR, status="disabled", reason="abuse")
    result = await users.set_status(session, user.id, actor=ACTOR, status="active")
    assert (result.status, result.disabled_reason, result.rev) == ("active", None, 3)
    assert len(await audit_rows(session, "user.enable")) == 1


async def test_changing_only_the_reason_does_not_bump_rev(
    session: AsyncSession, user: User
) -> None:
    await users.set_status(session, user.id, actor=ACTOR, status="disabled")
    result = await users.set_status(
        session, user.id, actor=ACTOR, status="disabled", reason="abuse", comment="жалобы"
    )
    assert (result.disabled_reason, result.rev) == ("abuse", 2)
    rows = await audit_rows(session, "user.disable")
    assert len(rows) == 2
    assert "жалобы" in (rows[1].summary or "")


async def test_repeating_the_current_status_is_a_no_op(session: AsyncSession, user: User) -> None:
    await users.set_status(session, user.id, actor=ACTOR, status="active")
    assert (await users.get_user(session, user.id)).rev == 1
    await users.set_status(session, user.id, actor=ACTOR, status="disabled")
    await users.set_status(session, user.id, actor=ACTOR, status="disabled")
    assert (await users.get_user(session, user.id)).rev == 2
    assert len(await audit_rows(session, "user.disable")) == 1


@pytest.mark.parametrize(
    ("status", "reason", "field"),
    [
        ("deleted", None, "status"),
        ("banned", None, "status"),
        ("", None, "status"),
        ("disabled", "because", "reason"),
        ("active", "admin", "reason"),
    ],
)
async def test_set_status_refuses_bad_input(
    session: AsyncSession, user: User, status: str, reason: str | None, field: str
) -> None:
    with pytest.raises(ValidationError) as err:
        await users.set_status(session, user.id, actor=ACTOR, status=status, reason=reason)
    assert err.value.field == field
    assert (await users.get_user(session, user.id)).status == "active"


# --- soft_delete_user -----------------------------------------------------------------------


async def test_soft_delete_marks_the_row_and_bumps_rev(session: AsyncSession, user: User) -> None:
    await users.set_status(session, user.id, actor=ACTOR, status="disabled", reason="abuse")
    later = FakeClock(START.timestamp() + 3600)
    result = await users.soft_delete_user(session, user.id, actor=ACTOR, clock=later)
    assert result.status == "deleted"
    assert result.disabled_reason is None
    assert result.deleted_at == later.now()
    assert result.rev == 3
    assert result.username == "alice"  # the name stays
    assert is_valid_secret(result.secret)  # the row (and so the tombstone) stays complete
    (row,) = await audit_rows(session, "user.delete")
    assert row.entity_id == user.id


async def test_a_deleted_user_cannot_be_changed(
    session: AsyncSession, user: User, plan: Plan
) -> None:
    await users.soft_delete_user(session, user.id, actor=ACTOR)
    calls: list[Callable[[], Awaitable[object]]] = [
        lambda: users.update_user(session, user.id, actor=ACTOR, notes="x"),
        lambda: users.set_plan(session, user.id, actor=ACTOR, plan_id=plan.id),
        lambda: users.set_expiry(session, user.id, actor=ACTOR, expires_on=date(2027, 1, 1)),
        lambda: users.set_status(session, user.id, actor=ACTOR, status="active"),
        lambda: users.rotate_secret(session, user.id, actor=ACTOR),
        lambda: users.soft_delete_user(session, user.id, actor=ACTOR),
    ]
    for call in calls:
        with pytest.raises(Conflict, match="удалён"):
            await call()
    assert (await users.get_user(session, user.id)).rev == 2


async def test_soft_delete_missing_user(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await users.soft_delete_user(session, 424242, actor=ACTOR)


async def test_soft_delete_keeps_sync_rows_as_the_tombstone(
    session: AsyncSession, plan: Plan
) -> None:
    node = await make_node(session)
    user = await make_user(session, plan, "alice")
    await users.soft_delete_user(session, user.id, actor=ACTOR)
    state = (await session.scalars(select(NodeUserState))).one()
    assert (state.node_id, state.user_id, state.applied_rev) == (node.id, user.id, 0)


# --- rotate_secret --------------------------------------------------------------------------


async def test_rotate_secret_generates_a_new_one_and_bumps_rev(
    session: AsyncSession, plan: Plan
) -> None:
    user = await make_user(session, plan, "alice", secret=SECRET_A)
    later = FakeClock(START.timestamp() + 90)
    result = await users.rotate_secret(session, user.id, actor=ACTOR, clock=later)
    assert is_valid_secret(result.secret)
    assert result.secret != SECRET_A
    assert result.rev == 2
    assert result.secret_rotated_at == later.now()
    assert result.updated_at == later.now()


async def test_rotate_secret_audit_shows_fingerprints_only(
    session: AsyncSession, plan: Plan
) -> None:
    user = await make_user(session, plan, "alice", secret=SECRET_A)
    result = await users.rotate_secret(session, user.id, actor=ACTOR, secret=SECRET_B)
    assert result.secret == SECRET_B
    (row,) = await audit_rows(session, "user.secret_rotate")
    diff = json.loads(row.diff_json or "")
    assert diff == {
        "secret_fp": {"from": secret_fingerprint(SECRET_A), "to": secret_fingerprint(SECRET_B)}
    }
    everything = await audit_text(session)
    for leaked in (SECRET_A, SECRET_B, SECRET_A.upper(), SECRET_B.upper()):
        assert leaked not in everything


async def test_rotate_secret_refuses_the_current_or_a_foreign_secret(
    session: AsyncSession, plan: Plan
) -> None:
    alice = await make_user(session, plan, "alice", secret=SECRET_A)
    await make_user(session, plan, "bob", secret=SECRET_B)
    with pytest.raises(ValidationError, match="совпадает") as err:
        await users.rotate_secret(session, alice.id, actor=ACTOR, secret=SECRET_A.upper())
    assert err.value.field == "secret"
    with pytest.raises(Conflict):
        await users.rotate_secret(session, alice.id, actor=ACTOR, secret=SECRET_B)
    with pytest.raises(ValidationError):
        await users.rotate_secret(session, alice.id, actor=ACTOR, secret="nope")
    assert (await users.get_user(session, alice.id)).secret == SECRET_A


async def test_rotate_secret_works_for_a_malformed_legacy_secret(
    session: AsyncSession, plan: Plan
) -> None:
    user = await make_user(session, plan, "alice")
    await session.execute(
        text("UPDATE users SET secret = 'not-hex-at-all' WHERE id = :i"), {"i": user.id}
    )
    result = await users.rotate_secret(session, user.id, actor=ACTOR)
    assert is_valid_secret(result.secret)
    (row,) = await audit_rows(session, "user.secret_rotate")
    diff = json.loads(row.diff_json or "")
    assert len(diff["secret_fp"]["from"]) == 12  # the generic digest of an arbitrary string
    assert diff["secret_fp"]["to"] == secret_fingerprint(result.secret)


# --- the rev-bump table ---------------------------------------------------------------------

Operation = Callable[[AsyncSession, User, Plan], Awaitable[object]]


def _op_update(**fields: object) -> Operation:
    async def run(s: AsyncSession, u: User, _p: Plan) -> object:
        return await users.update_user(s, u.id, actor=ACTOR, **fields)

    return run


async def _op_set_plan(s: AsyncSession, u: User, other: Plan) -> object:
    return await users.set_plan(s, u.id, actor=ACTOR, plan_id=other.id)


async def _op_expiry(s: AsyncSession, u: User, _p: Plan) -> object:
    return await users.set_expiry(s, u.id, actor=ACTOR, expires_on=date(2027, 3, 3))


async def _op_expiry_none(s: AsyncSession, u: User, _p: Plan) -> object:
    return await users.set_expiry(s, u.id, actor=ACTOR, expires_on=None)


async def _op_disable(s: AsyncSession, u: User, _p: Plan) -> object:
    return await users.set_status(s, u.id, actor=ACTOR, status="disabled")


async def _op_rotate(s: AsyncSession, u: User, _p: Plan) -> object:
    return await users.rotate_secret(s, u.id, actor=ACTOR)


async def _op_delete(s: AsyncSession, u: User, _p: Plan) -> object:
    return await users.soft_delete_user(s, u.id, actor=ACTOR)


async def _op_reason_only(s: AsyncSession, u: User, _p: Plan) -> object:
    await users.set_status(s, u.id, actor=ACTOR, status="disabled")
    return await users.set_status(s, u.id, actor=ACTOR, status="disabled", reason="abuse")


async def _op_enable_noop(s: AsyncSession, u: User, _p: Plan) -> object:
    return await users.set_status(s, u.id, actor=ACTOR, status="active")


async def _op_expiry_noop(s: AsyncSession, u: User, _p: Plan) -> object:
    return await users.set_expiry(s, u.id, actor=ACTOR, expires_on=date(2026, 11, 7))


# (operation, rev increments by this much)
REV_TABLE = [
    pytest.param(_op_update(display_name="Другое имя"), 0, id="display_name"),
    pytest.param(_op_update(email="x@example.com"), 0, id="email"),
    pytest.param(_op_update(notify_email=False), 0, id="notify_email"),
    pytest.param(_op_update(notify_telegram=False), 0, id="notify_telegram"),
    pytest.param(_op_update(category="работа"), 0, id="category"),
    pytest.param(_op_update(notes="заметка"), 0, id="notes"),
    pytest.param(_op_update(devices_override=9), 0, id="devices_override"),
    pytest.param(_op_set_plan, 0, id="plan"),
    pytest.param(_op_expiry, 1, id="expiry"),
    pytest.param(_op_expiry_none, 1, id="expiry_none"),
    pytest.param(_op_disable, 1, id="disable"),
    pytest.param(_op_rotate, 1, id="rotate_secret"),
    pytest.param(_op_delete, 1, id="soft_delete"),
    pytest.param(_op_reason_only, 1, id="disable_then_reason_only"),  # +1 for the disable only
    pytest.param(_op_enable_noop, 0, id="enable_when_active"),
    pytest.param(_op_expiry_noop, 0, id="same_expiry"),
]


@pytest.mark.parametrize(("operation", "bump"), REV_TABLE)
async def test_rev_bump_table(
    session: AsyncSession, user: User, other_plan: Plan, operation: Operation, bump: int
) -> None:
    before = user.rev
    await operation(session, user, other_plan)
    row = await session.scalar(select(User.rev).where(User.id == user.id))
    assert row == before + bump


async def test_every_mutator_bumps_rev_inside_the_same_flush(
    session: AsyncSession, user: User
) -> None:
    # No explicit flush or commit between the call and the raw read: the change is already there.
    await users.rotate_secret(session, user.id, actor=ACTOR)
    raw = (
        await session.execute(text("SELECT rev FROM users WHERE id = :i"), {"i": user.id})
    ).scalar_one()
    assert raw == 2


# --- the system user ------------------------------------------------------------------------


async def test_the_system_user_cannot_be_changed_deleted_or_linked(
    session: AsyncSession, plan: Plan
) -> None:
    system = await make_system_user(session)
    calls: list[Callable[[], Awaitable[object]]] = [
        lambda: users.update_user(session, system.id, actor=ACTOR, notes="x"),
        lambda: users.set_plan(session, system.id, actor=ACTOR, plan_id=plan.id),
        lambda: users.set_expiry(session, system.id, actor=ACTOR, expires_on=date(2027, 1, 1)),
        lambda: users.set_status(session, system.id, actor=ACTOR, status="disabled"),
        lambda: users.soft_delete_user(session, system.id, actor=ACTOR),
        lambda: users.rotate_secret(session, system.id, actor=ACTOR),
        lambda: users.links_for_user(session, system),
    ]
    for call in calls:
        with pytest.raises(Forbidden):
            await call()
    fresh = await users.get_user(session, system.id)
    assert (fresh.rev, fresh.status, fresh.secret, fresh.notes) == (1, "active", SECRET_C, None)
    assert await audit_rows(session, "user.update") == []


async def test_the_reserved_probe_name_cannot_be_taken_even_before_the_system_user_exists(
    session: AsyncSession, plan: Plan
) -> None:
    with pytest.raises(ValidationError, match="зарезервировано"):
        await make_user(session, plan, "_probe")


# --- links ----------------------------------------------------------------------------------


async def test_links_use_the_entry_points_in_sort_order(session: AsyncSession, plan: Plan) -> None:
    node = await make_node(session)
    first = await make_entry(session, node.id, host="a.example.com", label="Первая")
    second = await make_entry(
        session, node.id, host="b.example.com", label="Вторая", tls_domain="cdn.example.org"
    )
    user = await make_user(session, plan, "alice", secret=SECRET_A)

    links = await users.links_for_user(session, user)
    assert [link.label for link in links] == ["Первая", "Вторая"]
    assert links[0].url == (
        f"tg://proxy?server=a.example.com&port=443&secret=ee{SECRET_A}" + b"www.example.com".hex()
    )
    assert links[1].url.endswith(b"cdn.example.org".hex())
    assert links[0].web_url.startswith("https://t.me/proxy?")

    await eps.reorder_entry_points(session, actor=ACTOR, ordered_ids=[second.id, first.id])
    assert [link.label for link in await users.links_for_user(session, user)] == [
        "Вторая",
        "Первая",
    ]


async def test_links_skip_retired_and_hidden_entry_points(
    session: AsyncSession, plan: Plan
) -> None:
    node = await make_node(session)
    await make_entry(session, node.id, host="a.example.com", label="Видимая")
    hidden = await make_entry(
        session, node.id, host="b.example.com", label="Скрытая", in_links=False
    )
    retired = await make_entry(session, node.id, host="c.example.com", label="Выведенная")
    await eps.retire_entry_point(session, retired.id, actor=ACTOR)
    user = await make_user(session, plan, "alice")
    assert [link.label for link in await users.links_for_user(session, user)] == ["Видимая"]
    assert hidden.in_links is False


async def test_links_are_empty_without_entry_points_and_for_deleted_users(
    session: AsyncSession, plan: Plan
) -> None:
    user = await make_user(session, plan, "alice")
    assert await users.links_for_user(session, user) == []
    node = await make_node(session)
    await make_entry(session, node.id)
    assert len(await users.links_for_user(session, user)) == 1
    await users.soft_delete_user(session, user.id, actor=ACTOR)
    assert await users.links_for_user(session, user) == []


# --- audit hygiene --------------------------------------------------------------------------


async def test_no_plain_secret_reaches_the_audit_log_in_a_full_lifecycle(
    session: AsyncSession, plan: Plan, other_plan: Plan
) -> None:
    user = await make_user(session, plan, "alice", secret=SECRET_A, notes="любая заметка")
    await users.update_user(session, user.id, actor=ACTOR, display_name="Алиса", email="a@b.cd")
    await users.set_plan(session, user.id, actor=ACTOR, plan_id=other_plan.id)
    await users.set_expiry(session, user.id, actor=ACTOR, expires_on=date(2027, 1, 1))
    await users.set_status(session, user.id, actor=ACTOR, status="disabled")
    rotated = await users.rotate_secret(session, user.id, actor=ACTOR)
    new_secret = rotated.secret
    await users.soft_delete_user(session, user.id, actor=ACTOR)

    everything = await audit_text(session)
    assert SECRET_A not in everything
    assert new_secret not in everything
    assert f"ee{SECRET_A}" not in everything
    actions = [row.action for row in await audit_rows(session)]
    for expected in (
        "user.create",
        "user.update",
        "user.plan",
        "user.expiry",
        "user.disable",
        "user.secret_rotate",
        "user.delete",
    ):
        assert expected in actions
    assert all(
        row.actor == ACTOR for row in await audit_rows(session) if row.action.startswith("user.")
    )
