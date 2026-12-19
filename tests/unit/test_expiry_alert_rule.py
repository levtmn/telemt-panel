"""The ``expiry_not_enforced`` rule (design 7.4) and the facts the worker gathers for it."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import IpPresence, Node, NodeUserState, User
from mtpanel.domain.alerts_rules import EXPIRY_GRACE_S, ExpiredUserFact, run_rules
from mtpanel.worker.alerting import EXPIRY_PRESENCE_WINDOW_S, build_rule_input
from mtpanel.worker.state import WorkerState
from tests.unit.test_alerts_support import CRIT, T0, expired_fact, node, rule_input
from tests.unit.test_domain_support import make_plan, make_user

RULE = "expiry_not_enforced"


def findings(**kw):  # type: ignore[no-untyped-def]
    return list(run_rules(rule_input(**kw), only={RULE}).findings)


def test_grace_is_five_minutes() -> None:
    assert EXPIRY_GRACE_S == 300


@pytest.mark.parametrize(
    ("age", "met"),
    [(0, False), (299, False), (300, True), (301, True), (86400, True)],
)
def test_the_grace_boundary(age: int, met: bool) -> None:
    fact = expired_fact(expires_at=T0 - age)
    (f,) = findings(nodes=(node(1),), expired=(fact,))
    assert f.condition_met is met
    assert f.severity is CRIT
    assert f.subject_key == "node:1"
    assert f.pending_for_s == 0


@pytest.mark.parametrize(
    ("enabled", "ips", "met"),
    [(True, 0, True), (False, 0, False), (None, 0, False), (False, 2, True), (None, 1, True)],
)
def test_enabled_flag_or_active_ips(enabled: bool | None, ips: int, met: bool) -> None:
    fact = expired_fact(node_enabled=enabled, active_ips=ips)
    (f,) = findings(nodes=(node(1),), expired=(fact,))
    assert f.condition_met is met


def test_no_facts_is_clear_on_a_healthy_node() -> None:
    (f,) = findings(nodes=(node(1),))
    assert (f.condition_met, f.undecided) == (False, False)


def test_a_failing_poll_is_undecided_not_clear() -> None:
    (f,) = findings(nodes=(node(1, fast_fail_streak=2),))
    assert (f.condition_met, f.undecided) == (False, True)


def test_met_wins_over_a_failing_poll() -> None:
    (f,) = findings(nodes=(node(1, fast_fail_streak=2),), expired=(expired_fact(),))
    assert f.condition_met
    assert not f.undecided


@pytest.mark.parametrize("status", ["new", "provisioning", "paused", "removed", "error"])
def test_only_active_nodes_are_judged(status: str) -> None:
    assert findings(nodes=(node(1, status=status),), expired=(expired_fact(),)) == []


def test_one_finding_per_node_with_counts_and_names() -> None:
    facts = (
        expired_fact(1, 1, username="a"),
        expired_fact(2, 1, username="b", node_enabled=False, active_ips=3),
        expired_fact(3, 2, username="c"),
    )
    got = findings(nodes=(node(1), node(2), node(3)), expired=facts)
    by_node = {f.node_id: f for f in got}
    assert set(by_node) == {1, 2, 3}
    assert by_node[1].condition_met
    assert by_node[1].details["Пользователей"] == 2
    assert by_node[1].details["Всё ещё включены на узле"] == 1
    assert by_node[1].details["С активными подключениями"] == 1
    assert by_node[1].details["Пользователи"] == "a, b"
    assert "2 пользователя" in by_node[1].title_ru
    assert by_node[2].condition_met
    assert not by_node[3].condition_met


def test_many_users_are_summarised() -> None:
    facts = tuple(expired_fact(i, 1, username=f"u{i}") for i in range(1, 9))
    (f,) = findings(nodes=(node(1),), expired=facts)
    assert f.details["Пользователей"] == 8
    assert f.details["Пользователи"] == "u1, u2, u3, u4, u5 и ещё 3"


def test_a_paused_node_suppresses_via_the_status_rule() -> None:
    # paused nodes are not judged at all (the lifecycle freezes their alerts)
    assert findings(nodes=(node(1, status="paused"),), expired=(expired_fact(),)) == []


def test_no_secret_material_in_the_text() -> None:
    (f,) = findings(nodes=(node(1),), expired=(expired_fact(),))
    text = f.title_ru + repr(dict(f.details))
    assert "ee" + "0" * 32 not in text


# --- the facts query -------------------------------------------------------------------------


async def set_enabled(session: AsyncSession, node_id: int, user_id: int, value: bool) -> None:
    row = await session.get(NodeUserState, (node_id, user_id))
    assert row is not None  # created with the user (nodes existed first)
    row.obs_enabled = value


async def world(sm: async_sessionmaker[AsyncSession], *, mode: str = "managed") -> dict[str, int]:
    async with write_tx(sm) as session:
        plan = await make_plan(session)
        nodes = []
        for index, name in enumerate(("a", "b"), start=1):
            n = Node(
                name=name,
                status="active",
                mode=mode,
                public_ipv4=f"198.51.100.{index}",
                awg_ip=f"10.66.0.{10 + index}",
                tls_domain="t.example.com",
                created_at=0,
                updated_at=0,
            )
            session.add(n)
            nodes.append(n)
        await session.flush()
        ids: dict[str, int] = {"a": nodes[0].id, "b": nodes[1].id}
        for name, delta in (("old", -1000), ("fresh", -100), ("future", 5000)):
            u = await make_user(session, plan, name)
            u.expires_at = T0 + delta
            await session.flush()
            ids[name] = u.id
        return ids


async def test_facts_cover_enabled_and_present_users(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    ids = await world(sessionmaker)
    async with write_tx(sessionmaker) as session:
        for node_key in ("a", "b"):
            for user_key in ("old", "fresh", "future"):
                await set_enabled(session, ids[node_key], ids[user_key], True)
        # on node b the old user is observed disabled but still has a fresh IP
        row = await session.get(NodeUserState, (ids["b"], ids["old"]))
        assert row is not None
        row.obs_enabled = False
        session.add(
            IpPresence(
                user_id=ids["old"],
                node_id=ids["b"],
                ip="203.0.113.5",
                ip_key="203.0.113.5",
                first_seen=T0 - 60,
                last_seen=T0 - 30,
            )
        )
        # a stale IP of the fresh user on node a does not count
        session.add(
            IpPresence(
                user_id=ids["fresh"],
                node_id=ids["a"],
                ip="203.0.113.6",
                ip_key="203.0.113.6",
                first_seen=T0 - 900,
                last_seen=T0 - EXPIRY_PRESENCE_WINDOW_S - 1,
            )
        )
    async with sessionmaker() as session:
        inp = await build_rule_input(session, WorkerState(), T0, None)
    got = {(f.node_id, f.user_id): f for f in inp.expired_users}
    # 'fresh' expired only 100 s ago: inside the grace, so it is not even gathered
    assert set(got) == {(ids["a"], ids["old"]), (ids["b"], ids["old"])}
    assert got[(ids["a"], ids["old"])] == ExpiredUserFact(
        node_id=ids["a"],
        user_id=ids["old"],
        username="old",
        expires_at=T0 - 1000,
        node_enabled=True,
    )
    on_b = got[(ids["b"], ids["old"])]
    assert (on_b.node_enabled, on_b.active_ips) == (None, 1)


async def test_observe_mode_nodes_are_not_gathered(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    ids = await world(sessionmaker, mode="observe")
    async with write_tx(sessionmaker) as session:
        await set_enabled(session, ids["a"], ids["old"], True)
    async with sessionmaker() as session:
        inp = await build_rule_input(session, WorkerState(), T0, None)
    assert inp.expired_users == ()


async def test_disabled_system_and_unexpired_users_are_not_gathered(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    ids = await world(sessionmaker)
    async with write_tx(sessionmaker) as session:
        for key in ("old", "future"):
            await set_enabled(session, ids["a"], ids[key], True)
        user = await session.get(User, ids["old"])
        assert user is not None
        user.status = "disabled"
        user.disabled_reason = "admin"
    async with sessionmaker() as session:
        inp = await build_rule_input(session, WorkerState(), T0, None)
    assert inp.expired_users == ()
