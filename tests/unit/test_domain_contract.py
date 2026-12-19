"""Cross-cutting contract of the domain modules: no commits, one audit row per mutation, no I/O."""

from __future__ import annotations

import ast
import json
from collections.abc import Awaitable, Callable
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

import mtpanel.domain.entry_points as entry_points_module
import mtpanel.domain.errors as errors_module
import mtpanel.domain.nodes as nodes_module
import mtpanel.domain.plans as plans_module
import mtpanel.domain.users as users_module
from mtpanel.db.models import AuditLog, EntryPoint, Node, Plan, User
from mtpanel.domain import entry_points as eps
from mtpanel.domain import nodes, plans, users
from mtpanel.domain.errors import DomainError
from tests.unit.test_domain_support import (
    ACTOR,
    SECRET_A,
    SECRET_B,
    audit_rows,
    audit_text,
    make_box,
    make_clock,
    make_entry,
    make_node,
    make_plan,
    make_settings,
    make_user,
)

MODULES = [users_module, plans_module, entry_points_module, nodes_module, errors_module]
API_SECRET = "Zk3-obviously-fake-auth-header-1"

Mutation = Callable[[AsyncSession], Awaitable[object]]


async def _world(session: AsyncSession) -> dict[str, int]:
    """A small database every mutation below can act on."""
    plan = await make_plan(session)
    spare = await make_plan(session, code="spare", name="Запасной", kind="free", devices=None)
    unused = await make_plan(session, code="unused", name="Лишний")
    node = await make_node(session)
    first = await make_entry(session, node.id, host="a.example.com", label="A")
    second = await make_entry(session, node.id, host="b.example.com", label="B")
    third = await make_entry(session, node.id, host="c.example.com", label="C")
    user = await make_user(session, plan, "alice", expires_on=date(2026, 11, 7))
    await nodes.set_api_auth(session, node.id, API_SECRET + "0", box=make_box(), actor=ACTOR)
    await nodes.set_api_auth(session, node.id, API_SECRET + "1", box=make_box(), actor=ACTOR)
    return {
        "plan": plan.id,
        "spare": spare.id,
        "unused": unused.id,
        "node": node.id,
        "first": first.id,
        "second": second.id,
        "third": third.id,
        "user": user.id,
    }


def _mutations(ids: dict[str, int]) -> list[tuple[str, str, Mutation]]:
    """(name, expected audit action, the call) for every public mutator."""
    clock = make_clock()

    async def create_user(s: AsyncSession) -> object:
        return await users.create_user(
            s, actor=ACTOR, username="bob", display_name="Боб", plan_id=ids["plan"], clock=clock
        )

    async def update_user(s: AsyncSession) -> object:
        return await users.update_user(s, ids["user"], actor=ACTOR, notes="x", clock=clock)

    async def set_plan(s: AsyncSession) -> object:
        return await users.set_plan(s, ids["user"], actor=ACTOR, plan_id=ids["spare"], clock=clock)

    async def set_expiry(s: AsyncSession) -> object:
        return await users.set_expiry(
            s, ids["user"], actor=ACTOR, expires_on=date(2027, 1, 1), clock=clock
        )

    async def set_status(s: AsyncSession) -> object:
        return await users.set_status(s, ids["user"], actor=ACTOR, status="disabled", clock=clock)

    async def rotate_secret(s: AsyncSession) -> object:
        return await users.rotate_secret(s, ids["user"], actor=ACTOR, clock=clock)

    async def soft_delete(s: AsyncSession) -> object:
        return await users.soft_delete_user(s, ids["user"], actor=ACTOR, clock=clock)

    async def create_plan(s: AsyncSession) -> object:
        return await plans.create_plan(
            s, actor=ACTOR, code="new", name="Новый", kind="paid", clock=clock
        )

    async def update_plan(s: AsyncSession) -> object:
        return await plans.update_plan(s, ids["plan"], actor=ACTOR, devices=9, clock=clock)

    async def deactivate_plan(s: AsyncSession) -> object:
        return await plans.deactivate_plan(s, ids["plan"], actor=ACTOR, clock=clock)

    async def delete_plan(s: AsyncSession) -> object:
        return await plans.delete_plan(s, ids["unused"], actor=ACTOR, clock=clock)

    async def create_entry(s: AsyncSession) -> object:
        return await eps.create_entry_point(
            s,
            actor=ACTOR,
            node_id=ids["node"],
            kind="direct",
            label="Новая",
            host="d.example.com",
            tls_domain="www.example.com",
            clock=clock,
        )

    async def update_entry(s: AsyncSession) -> object:
        return await eps.update_entry_point(s, ids["first"], actor=ACTOR, label="Иная", clock=clock)

    async def retire_entry(s: AsyncSession) -> object:
        return await eps.retire_entry_point(s, ids["first"], actor=ACTOR, clock=clock)

    async def reorder_entries(s: AsyncSession) -> object:
        # the exact live set (earlier mutations may have added one), in reverse
        live = [row.id for row in await eps.list_entry_points(s)]
        return await eps.reorder_entry_points(s, actor=ACTOR, ordered_ids=live[::-1], clock=clock)

    async def create_node(s: AsyncSession) -> object:
        return await nodes.create_node(
            s,
            actor=ACTOR,
            name="node-b",
            public_ipv4="1.1.1.1",
            awg_ip="10.66.0.12",
            tls_domain="www.example.com",
            settings=make_settings(),
            clock=clock,
        )

    async def update_node(s: AsyncSession) -> object:
        return await nodes.update_node(s, ids["node"], actor=ACTOR, notes="x", clock=clock)

    async def set_api_auth(s: AsyncSession) -> object:
        return await nodes.set_api_auth(
            s, ids["node"], API_SECRET + "2", box=make_box(), actor=ACTOR, clock=clock
        )

    async def clear_prev(s: AsyncSession) -> object:
        return await nodes.clear_api_auth_prev(s, ids["node"], actor=ACTOR, clock=clock)

    return [
        ("create_user", "user.create", create_user),
        ("update_user", "user.update", update_user),
        ("set_plan", "user.plan", set_plan),
        ("set_expiry", "user.expiry", set_expiry),
        ("set_status", "user.disable", set_status),
        ("rotate_secret", "user.secret_rotate", rotate_secret),
        ("soft_delete_user", "user.delete", soft_delete),
        ("create_plan", "plan.create", create_plan),
        ("update_plan", "plan.update", update_plan),
        ("deactivate_plan", "plan.deactivate", deactivate_plan),
        ("delete_plan", "plan.delete", delete_plan),
        ("create_entry_point", "entry_point.create", create_entry),
        ("update_entry_point", "entry_point.update", update_entry),
        ("reorder_entry_points", "entry_point.reorder", reorder_entries),
        ("retire_entry_point", "entry_point.retire", retire_entry),  # after the reorder: it needs
        ("create_node", "node.create", create_node),
        ("update_node", "node.update", update_node),
        ("set_api_auth", "node.api_auth", set_api_auth),
        ("clear_api_auth_prev", "node.api_auth_prev_clear", clear_prev),
    ]


MUTATION_NAMES = [name for name, _action, _call in _mutations({})]


@pytest.mark.parametrize("name", MUTATION_NAMES)
async def test_every_mutator_writes_exactly_one_audit_row(session: AsyncSession, name: str) -> None:
    ids = await _world(session)
    action, call = next((a, c) for n, a, c in _mutations(ids) if n == name)
    before = len(await audit_rows(session))
    await call(session)
    rows = await audit_rows(session)
    assert len(rows) == before + 1
    row = rows[-1]
    assert row.action == action
    assert row.actor == ACTOR
    assert row.entity_type == action.split(".")[0]
    assert row.at == make_clock().now()
    assert row.summary
    json.loads(row.diff_json or "null")  # valid JSON (or none)


async def test_no_mutator_commits(session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> None:
    ids = await _world(session)

    async def forbidden_commit(self: AsyncSession) -> None:  # pragma: no cover - must not run
        raise AssertionError("a domain function committed")

    monkeypatch.setattr(AsyncSession, "commit", forbidden_commit)
    refused: list[str] = []
    for name, _action, call in _mutations(ids):
        try:
            await call(session)
        except AssertionError:
            raise  # the forbidden commit
        except DomainError:
            refused.append(name)
    # every mutator really ran (a refusal would have skipped the very code under test), in an
    # order in which each one is legal: the exact live set for the reorder, a user still present...
    assert refused == []
    # everything done above is still part of the caller's open transaction
    assert session.in_transaction()
    assert not session.in_nested_transaction()
    await session.rollback()
    for model in (User, Plan, Node, EntryPoint, AuditLog):
        assert (await session.scalar(select(func.count()).select_from(model))) == 0


async def test_failed_calls_change_nothing(session: AsyncSession) -> None:
    ids = await _world(session)
    audits = await audit_text(session)
    state = await _snapshot(session)
    failing: list[Awaitable[object]] = [
        users.create_user(
            session, actor=ACTOR, username="alice", display_name="X", plan_id=ids["plan"]
        ),
        users.update_user(session, ids["user"], actor=ACTOR, display_name=""),
        users.set_plan(session, ids["user"], actor=ACTOR, plan_id=9999),
        users.set_expiry(session, ids["user"], actor=ACTOR, expires_on="2027-01-01"),  # type: ignore[arg-type]
        users.set_status(session, ids["user"], actor=ACTOR, status="deleted"),
        users.rotate_secret(session, ids["user"], actor=ACTOR, secret="nope"),
        plans.create_plan(session, actor=ACTOR, code="x", name="Х", kind="gold"),
        plans.update_plan(session, ids["plan"], actor=ACTOR, devices=0),
        plans.delete_plan(session, ids["plan"], actor=ACTOR),
        eps.create_entry_point(
            session,
            actor=ACTOR,
            node_id=ids["node"],
            kind="direct",
            label="dup",
            host="a.example.com",
            tls_domain="www.example.com",
        ),
        eps.update_entry_point(session, ids["first"], actor=ACTOR, port=0),
        eps.reorder_entry_points(session, actor=ACTOR, ordered_ids=[1]),
        nodes.create_node(
            session,
            actor=ACTOR,
            name="Bad Name",
            public_ipv4="10.0.0.1",
            awg_ip="10.66.0.30",
            tls_domain="www.example.com",
            settings=make_settings(),
        ),
        nodes.update_node(session, ids["node"], actor=ACTOR, listen_port=0),
        nodes.set_api_auth(session, ids["node"], "x", box=make_box(), actor=ACTOR),
    ]
    for pending in failing:
        with pytest.raises(Exception):  # noqa: B017, PT011 - the type differs per call
            await pending
    assert await audit_text(session) == audits
    assert await _snapshot(session) == state


async def _snapshot(session: AsyncSession) -> list[tuple[object, ...]]:
    tables = ("users", "plans", "nodes", "entry_points", "subscription_periods", "node_user_state")
    rows: list[tuple[object, ...]] = []
    for table in tables:
        result = await session.execute(text(f"SELECT * FROM {table} ORDER BY 1, 2"))
        rows.extend(tuple(row) for row in result.all())
    return rows


async def test_the_audit_log_never_holds_a_secret_after_a_full_workout(
    session: AsyncSession,
) -> None:
    ids = await _world(session)
    await users.rotate_secret(session, ids["user"], actor=ACTOR, secret=SECRET_A)
    await users.rotate_secret(session, ids["user"], actor=ACTOR, secret=SECRET_B)
    await users.create_user(
        session,
        actor=ACTOR,
        username="bob",
        display_name="Боб",
        plan_id=ids["plan"],
        notes="секрет " + SECRET_A,  # even a pasted secret in a free-text field is masked
    )
    user = await users.get_user(session, ids["user"])
    await nodes.set_api_auth(session, ids["node"], API_SECRET + "9", box=make_box(), actor=ACTOR)
    everything = await audit_text(session)
    for needle in (SECRET_A, SECRET_B, user.secret, API_SECRET):
        assert needle not in everything
    raw = (
        await session.execute(text("SELECT group_concat(diff_json || summary) FROM audit_log"))
    ).scalar_one()
    assert SECRET_A not in raw
    assert user.secret not in raw


# --- the modules do no I/O -------------------------------------------------------------------

FORBIDDEN_IMPORTS = {
    "httpx",
    "asyncssh",
    "aiosmtplib",
    "aiogram",
    "socket",
    "subprocess",
    "urllib",
    "requests",
    "asyncio.subprocess",
}


@pytest.mark.parametrize("module", MODULES, ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_domain_modules_import_no_network_or_process_code(module: object) -> None:
    source = Path(module.__file__).read_text(encoding="utf-8")  # type: ignore[attr-defined]
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    for name in imported:
        assert name not in FORBIDDEN_IMPORTS
        assert name.split(".")[0] not in FORBIDDEN_IMPORTS
    called = {
        node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
    }
    assert "commit" not in called  # the caller owns the transaction
    assert "print" not in called
    assert "logging" not in imported  # nothing here logs: secrets could pass through


@pytest.mark.parametrize("module", MODULES[:4], ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_every_public_function_is_async_and_keyword_only_after_the_session(module: object) -> None:
    import inspect

    public = [
        obj
        for name, obj in vars(module).items()
        if not name.startswith("_")
        and inspect.iscoroutinefunction(obj)
        and obj.__module__ == module.__name__  # type: ignore[attr-defined]
    ]
    for function in public:
        parameters = list(inspect.signature(function).parameters.values())
        assert parameters[0].name == "session", function.__name__
        for parameter in parameters[1:]:
            if parameter.kind is inspect.Parameter.VAR_KEYWORD:
                continue
            # the one identifying argument may be positional (get_user(session, 5)); everything
            # else, notably ``actor``, must be passed by keyword
            allowed_positional = {
                "user_id",
                "plan_id",
                "node_id",
                "entry_point_id",
                "secret",
                "username",
                "name",
                "code",
                "user",
                "now",
            }
            if parameter.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD:
                assert parameter.name in allowed_positional, (
                    f"{function.__name__}({parameter.name}) is not keyword-only"
                )
                assert parameter.name != "actor"
