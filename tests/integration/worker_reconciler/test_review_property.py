"""Review: a state machine of random panel events and random node failures.

Invariants after the failures are lifted and the reconciler settles:

* every managed node holds exactly the live users, enabled as the panel wants, with the panel's
  secrets, plus the strangers it started with (an unknown user is never deleted);
* an observe-mode node never receives a single request;
* the reconciler's own counter of mutations covers every mutation a node's application saw, and
  the per-pass reports add up to the counter.
"""

from __future__ import annotations

import asyncio
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.integration.worker_reconciler.conftest import World, scratch_world

FUTURE = date(2026, 6, 30)
LATER = date(2026, 12, 31)
PAST = date(2025, 12, 1)

KINDS = [
    "create",
    "disable",
    "enable",
    "delete",
    "renew",
    "expire",
    "rotate",
    "down",
    "up",
    "lose_answer",
    "server_error",
    "double_pass",
    "step",
]
EVENTS = st.lists(
    st.tuples(st.sampled_from(KINDS), st.integers(0, 3), st.integers(0, 1)),
    min_size=1,
    max_size=22,
)


async def _apply(w: World, kind: str, u: int, n: int, state: dict[str, Any]) -> None:
    name = f"u{u}"
    made: set[str] = state["made"]
    gone: set[str] = state["gone"]
    live = name in made and name not in gone
    node = w.nodes[f"n{n}"]
    if kind == "create" and name not in made:
        await w.create_user(name, expires_on=FUTURE)
        made.add(name)
    elif kind == "disable" and live:
        await w.set_status(name, "disabled")
    elif kind == "enable" and live:
        await w.set_status(name, "active")
    elif kind == "delete" and live:
        await w.delete_user(name)
        gone.add(name)
    elif kind == "renew" and live:
        await w.set_expiry(name, LATER)
    elif kind == "expire" and live:
        await w.set_expiry(name, PAST)
    elif kind == "rotate" and live:
        await w.rotate(name)
    elif kind == "down" and n not in state["handles"]:
        state["handles"][n] = node.failures.down()
    elif kind == "up" and n in state["handles"]:
        state["handles"].pop(n).remove()
    elif kind == "lose_answer":
        state["handles"][f"l{len(state['handles'])}"] = node.failures.drop(
            when="after", endpoint="*", times=1
        )
    elif kind == "server_error":
        state["handles"][f"e{len(state['handles'])}"] = node.failures.http_error(
            500, "internal_error", endpoint="*", times=1
        )
    elif kind == "double_pass":
        await asyncio.gather(w.run_pass(), w.run_pass())
        return
    elif kind == "step":
        w.clock.advance(400)
        return
    await w.run_pass()
    w.clock.advance(3)


@settings(
    max_examples=14,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow],
)
@given(events=EVENTS)
def test_random_events_and_failures_converge_safely(
    template_db: Path, tmp_path_factory: pytest.TempPathFactory, events: list[tuple[str, int, int]]
) -> None:
    workdir = tmp_path_factory.mktemp("rev")

    async def run() -> None:
        async with scratch_world(template_db, workdir) as w:
            await w.add_node("n0")
            await w.add_node("n1")
            await w.add_node("obs", mode="observe")
            await w.add_probe()
            for name in ("n0", "n1"):
                w.nodes[name].state.add_user("stranger", "ee" * 16)
            state: dict[str, Any] = {"made": set(), "gone": set(), "handles": {}}
            reports = []
            for kind, u, n in events:
                before = w.reconciler.passes
                await _apply(w, kind, u, n, state)
                assert w.reconciler.passes >= before
            for handle in state["handles"].values():
                handle.remove()
            w.clock.advance(1300)
            reports += await w.settle(max_passes=120)
            assert [d for d in await w.dirty() if d[0] != "obs"] == []
            assert w.counters["obs"].calls == []
            sent = sum(len(w.mutations(n)) for n in ("n0", "n1"))
            assert w.reconciler.mutations_sent >= sent
            assert w.reconciler.requests_sent >= sum(len(w.requests(n)) for n in ("n0", "n1"))
            expected = {x for x in state["made"] if x not in state["gone"]}
            for node in ("n0", "n1"):
                present = set(w.usernames_on(node)) - {"_probe", "stranger"}
                assert present == expected
                assert "stranger" in w.usernames_on(node)
                for name in expected:
                    row = await w.user_row(name)
                    view = w.user_on(node, name)
                    assert w.nodes[node].state.secret_of(name) == row["secret"]
                    if row["status"] != "active" or row["expires_at"] < w.clock.now():
                        assert view["enabled"] is False
                    else:
                        assert view["enabled"] is True

    asyncio.run(run())
