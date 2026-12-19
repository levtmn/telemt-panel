"""Review round 1: exact boundaries of the ``expiry_not_enforced`` facts query."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import IpPresence, NodeUserState, User
from mtpanel.domain.alerts_rules import EXPIRY_GRACE_S
from mtpanel.worker.alerting import EXPIRY_PRESENCE_WINDOW_S, build_rule_input
from mtpanel.worker.state import WorkerState
from tests.unit.test_expiry_alert_rule import T0, world


async def gathered(sm: async_sessionmaker[AsyncSession]) -> set[tuple[int, int]]:
    async with sm() as session:
        inp = await build_rule_input(session, WorkerState(), T0, None)
    return {(f.node_id, f.user_id) for f in inp.expired_users}


async def test_the_grace_boundary_of_the_expiry_in_the_facts(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    ids = await world(sessionmaker)
    async with write_tx(sessionmaker) as session:
        user = await session.get(User, ids["fresh"])
        assert user is not None
        user.expires_at = T0 - EXPIRY_GRACE_S + 1  # one second inside the grace
        row = await session.get(NodeUserState, (ids["a"], ids["fresh"]))
        assert row is not None
        row.obs_enabled = True
    assert (ids["a"], ids["fresh"]) not in await gathered(sessionmaker)
    async with write_tx(sessionmaker) as session:
        user = await session.get(User, ids["fresh"])
        assert user is not None
        user.expires_at = T0 - EXPIRY_GRACE_S  # exactly five minutes
    assert (ids["a"], ids["fresh"]) in await gathered(sessionmaker)


async def test_the_presence_window_boundary_in_the_facts(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    ids = await world(sessionmaker)
    async with write_tx(sessionmaker) as session:
        for key, seen in (
            ("a", T0 - EXPIRY_PRESENCE_WINDOW_S),
            ("b", T0 - EXPIRY_PRESENCE_WINDOW_S - 1),
        ):
            session.add(
                IpPresence(
                    user_id=ids["old"],
                    node_id=ids[key],
                    ip="203.0.113.5",
                    ip_key="203.0.113.5",
                    first_seen=T0 - 900,
                    last_seen=seen,
                )
            )
    assert await gathered(sessionmaker) == {(ids["a"], ids["old"])}
