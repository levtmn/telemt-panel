# ruff: noqa: PT018, E501  (compound asserts keep the failing operand readable; divider lines)
"""Executing the unknown-user commands in the worker: accept reads, delete is guarded."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import AuditLog, Node, NodeUserState, Plan, SubscriptionPeriod, User
from mtpanel.domain.reconcile_ops import (
    COMMAND_TTL_S,
    KEEP_RESULT_S,
    MSG_UNREADABLE,
    execute_commands,
    list_commands,
    request_accept,
    request_delete,
)
from mtpanel.telemt.client import TelemtClient
from mtpanel.timeutil import FakeClock, expiry_ts, to_telemt_rfc3339
from tests.integration.fake_telemt.node import FakeNode
from tests.unit.test_node_mode_support import ACTOR, NOW, SECRET_A, SECRET_B, mk_node, mk_user

STRANGER_SECRET = "00112233445566778899aabbccddeeff"


class Leaser:
    """The part of the client pool the executor uses, backed by in-process fake nodes."""

    def __init__(self) -> None:
        self.nodes: dict[int, FakeNode] = {}
        self.leased = 0

    @asynccontextmanager
    async def lease(self, node: Node) -> AsyncIterator[TelemtClient]:
        self.leased += 1
        yield self.nodes[node.id].client()


class Env:
    def __init__(
        self,
        sm: async_sessionmaker[AsyncSession],
        fake: FakeNode,
        node_id: int,
        leaser: Leaser,
    ) -> None:
        self.sm, self.fake, self.node_id, self.leaser = sm, fake, node_id, leaser
        self.clock = FakeClock(NOW)

    async def request_accept(self, name: str) -> None:
        async with write_tx(self.sm) as s:
            await request_accept(s, self.node_id, name, actor=ACTOR, clock=self.clock)

    async def request_delete(self, name: str, **kw: object) -> None:
        async with write_tx(self.sm) as s:
            await request_delete(s, self.node_id, name, confirm=name, actor=ACTOR, clock=self.clock)

    async def run(self, **kw: object) -> list[tuple[str, str, str]]:
        out = await execute_commands(self.sm, self.leaser, self.clock, **kw)  # type: ignore[arg-type]
        return [(o.kind, o.state, o.message) for o in out]

    async def mutations(self) -> list[tuple[str, str]]:
        return [(r.method, r.path) for r in self.fake.requests if r.method != "GET"]


@pytest.fixture
async def env(
    sessionmaker: async_sessionmaker[AsyncSession], fake_node: Callable[..., FakeNode]
) -> Env:
    fake = fake_node("alpha", tls_domain="tls.example.com")
    async with write_tx(sessionmaker) as s:
        node = await mk_node(s, "alpha", mode="managed")
        node_id = node.id
    leaser = Leaser()
    leaser.nodes[node_id] = fake
    return Env(sessionmaker, fake, node_id, leaser)


# --- accept ------------------------------------------------------------------------------------------


async def test_accept_creates_the_user_from_the_node(env: Env) -> None:
    expires = expiry_ts(__import__("datetime").date(2027, 3, 1))
    env.fake.state.add_user(
        "stranger", STRANGER_SECRET, expiration_rfc3339=to_telemt_rfc3339(expires)
    )
    await env.request_accept("stranger")
    assert await env.run() == [("accept", "done", "Пользователь принят в панель")]
    async with env.sm() as s:
        user = (await s.execute(select(User).where(User.username == "stranger"))).scalar_one()
        assert user.secret == STRANGER_SECRET
        assert (user.status, user.expires_at, user.expiry_nonstandard, user.rev) == (
            "active",
            expires,
            False,
            1,
        )
        assert user.is_system is False and user.display_name == "stranger"
        plan = await s.get(Plan, user.plan_id)
        assert plan is not None and plan.code == "import"
        period = (
            await s.execute(select(SubscriptionPeriod).where(SubscriptionPeriod.user_id == user.id))
        ).scalar_one()
        assert period.source == "node_accept" and period.new_expires_at == expires
        row = (
            await s.execute(select(NodeUserState).where(NodeUserState.user_id == user.id))
        ).scalar_one()
        assert row.applied_rev == 0 and row.node_id == env.node_id
        audit = (
            await s.execute(select(AuditLog).where(AuditLog.action == "user.accept_from_node"))
        ).scalar_one()
        assert STRANGER_SECRET not in f"{audit.summary} {audit.diff_json}"
        (command,) = await list_commands(s)
        assert command.state == "done" and command.done_at == NOW
    assert await env.mutations() == []  # accepting only reads from the node


async def test_accept_keeps_the_nodes_enabled_flag_and_odd_expiry(env: Env) -> None:
    odd = NOW + 12_345
    env.fake.state.add_user(
        "off", STRANGER_SECRET, enabled=False, expiration_rfc3339=to_telemt_rfc3339(odd)
    )
    await env.request_accept("off")
    await env.run()
    async with env.sm() as s:
        user = (await s.execute(select(User).where(User.username == "off"))).scalar_one()
        assert (user.status, user.disabled_reason) == ("disabled", "admin")
        assert (user.expires_at, user.expiry_nonstandard) == (odd, True)


async def test_accept_user_without_expiry(env: Env) -> None:
    env.fake.state.add_user("forever", STRANGER_SECRET)
    await env.request_accept("forever")
    await env.run()
    async with env.sm() as s:
        user = (await s.execute(select(User).where(User.username == "forever"))).scalar_one()
        assert (user.expires_at, user.expiry_nonstandard) == (None, False)


async def test_accept_on_an_observed_node_is_allowed(
    sessionmaker: async_sessionmaker[AsyncSession], fake_node: Callable[..., FakeNode]
) -> None:
    fake = fake_node("obs")
    async with write_tx(sessionmaker) as s:
        node = await mk_node(s, "obs", mode="observe")
        node_id = node.id
    leaser = Leaser()
    leaser.nodes[node_id] = fake
    env = Env(sessionmaker, fake, node_id, leaser)
    fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_accept("stranger")
    assert (await env.run())[0][1] == "done"


async def test_accept_without_readable_links_explains_what_to_do(
    sessionmaker: async_sessionmaker[AsyncSession], fake_node: Callable[..., FakeNode]
) -> None:
    fake = fake_node("nolinks", modes=(True, False, False))  # classic links only: no ee secret
    async with write_tx(sessionmaker) as s:
        node = await mk_node(s, "nolinks", mode="observe")
        node_id = node.id
    leaser = Leaser()
    leaser.nodes[node_id] = fake
    env = Env(sessionmaker, fake, node_id, leaser)
    fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_accept("stranger")
    assert await env.run() == [("accept", "failed", MSG_UNREADABLE)]
    assert STRANGER_SECRET not in MSG_UNREADABLE
    async with env.sm() as s:
        assert await s.scalar(select(User.id).where(User.username == "stranger")) is None


async def test_accept_user_vanished_from_the_node(env: Env) -> None:
    await env.request_accept("ghost")
    assert await env.run() == [("accept", "failed", "Такого пользователя уже нет на ноде")]


async def test_accept_secret_clash_with_a_panel_user(env: Env) -> None:
    async with write_tx(env.sm) as s:
        await mk_user(s, "holder", secret=STRANGER_SECRET)
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_accept("stranger")
    (outcome,) = await env.run()
    assert outcome[:2] == ("accept", "failed")
    assert STRANGER_SECRET not in outcome[2]


async def test_accept_when_the_panel_got_the_user_meanwhile_is_a_noop(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_accept("stranger")
    async with write_tx(env.sm) as s:
        await mk_user(s, "stranger", secret=SECRET_B)
    assert await env.run() == [("accept", "done", "Пользователь уже в панели")]
    async with env.sm() as s:
        assert await s.scalar(select(User.secret).where(User.username == "stranger")) == SECRET_B


async def test_accept_node_down_keeps_a_safe_message(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    env.fake.failures.down()
    await env.request_accept("stranger")
    (outcome,) = await env.run()
    assert outcome[:2] == ("accept", "failed")
    assert STRANGER_SECRET not in outcome[2] and "fake-auth" not in outcome[2]


async def test_executing_twice_does_nothing_more(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_accept("stranger")
    assert len(await env.run()) == 1
    assert await env.run() == []
    assert env.leaser.leased == 1


# --- delete ------------------------------------------------------------------------------------------


async def test_delete_removes_exactly_the_named_user(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    env.fake.state.add_user("bystander", SECRET_A)
    await env.request_delete("stranger")
    assert await env.run() == [("delete", "done", "Пользователь удалён с ноды")]
    assert await env.mutations() == [("DELETE", "/v1/users/stranger")]
    assert "bystander" in env.fake.state.usernames and "stranger" not in env.fake.state.usernames
    async with env.sm() as s:
        actions = list(await s.scalars(select(AuditLog.action).order_by(AuditLog.id)))
        assert actions == ["node.unknown_delete_requested", "node.unknown_delete"]


async def test_delete_of_a_user_already_gone_is_done(env: Env) -> None:
    await env.request_delete("ghost")
    assert (await env.run())[0][:2] == ("delete", "done")


async def test_delete_refused_when_the_node_got_paused_after_the_request(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_delete("stranger")
    async with write_tx(env.sm) as s:
        node = await s.get(Node, env.node_id)
        assert node is not None
        node.sync_paused = True
    (outcome,) = await env.run()
    assert outcome[:2] == ("delete", "failed")
    assert await env.mutations() == []
    assert "stranger" in env.fake.state.usernames


async def test_delete_refused_when_the_node_went_back_to_observe(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_delete("stranger")
    async with write_tx(env.sm) as s:
        node = await s.get(Node, env.node_id)
        assert node is not None
        node.mode = "observe"
    assert (await env.run())[0][1] == "failed"
    assert await env.mutations() == []


async def test_delete_refused_when_the_panel_got_a_live_user_of_that_name(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_delete("stranger")
    async with write_tx(env.sm) as s:
        await mk_user(s, "stranger")
    assert (await env.run())[0][1] == "failed"
    assert await env.mutations() == []


async def test_delete_refused_while_the_clock_guard_trips(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_delete("stranger")

    async def suspended(session: AsyncSession, now: int) -> bool:
        return True

    assert (await env.run(clock_suspended=suspended))[0][1] == "failed"
    assert await env.mutations() == []


async def test_delete_node_failure_is_recorded_not_raised(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    await env.request_delete("stranger")
    env.fake.failures.down()
    (outcome,) = await env.run()
    assert outcome[:2] == ("delete", "failed")
    assert "stranger" in env.fake.state.usernames


# --- ageing ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("age", "state"), [(COMMAND_TTL_S, "done"), (COMMAND_TTL_S + 1, "failed")])
async def test_a_command_older_than_the_ttl_is_not_executed(env: Env, age: int, state: str) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    env.fake.state.add_user("bystander", SECRET_A)  # telemt refuses to delete its last user
    await env.request_delete("stranger")
    env.clock.advance(age)
    (outcome,) = await env.run()
    assert outcome[1] == state, outcome
    assert ("stranger" in env.fake.state.usernames) is (state == "failed")


@pytest.mark.parametrize(("age", "kept"), [(KEEP_RESULT_S, True), (KEEP_RESULT_S + 1, False)])
async def test_finished_commands_are_purged_after_a_day(env: Env, age: int, kept: bool) -> None:
    await env.request_accept("ghost")
    await env.run()
    env.clock.advance(age)
    await env.run()
    async with env.sm() as s:
        assert bool(await list_commands(s)) is kept


async def test_the_executor_handles_a_bounded_batch(env: Env) -> None:
    for i in range(25):
        await env.request_accept(f"ghost{i:02d}")
    assert len(await env.run()) == 20
    assert len(await env.run()) == 5
    assert await env.run() == []
