"""Model-based test of the mass-change guard: random event streams against a history oracle.

The guard prunes and consumes in place. The oracle below never forgets anything: it keeps the full
call history of every node and answers each query by looking at the history alone (is the event
inside the window, was a permission valid when it happened, did the admin acknowledge it with a
later "Разрешить"). Random operation streams must give identical counts and verdicts, so a pruning,
boundary or consumption slip shows up as a concrete shrunk stream.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from fractions import Fraction

from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.guard import MassChangeGuard, TripReason

PROP = settings(max_examples=400, deadline=None, derandomize=True)
T0 = 1_800_000_000
WINDOW = 600
PERMISSION = 1800


@dataclass
class Event:
    t: int
    kind: str  # "delete" | "disable"
    counted: bool


@dataclass
class NodeHistory:
    events: list[Event] = field(default_factory=list)
    allow_calls: list[int] = field(default_factory=list)  # times, in call order
    forgotten_before: int = 0  # events[:forgotten_before] were acknowledged by a later allow
    grants: dict[int, int] = field(default_factory=dict)


class Oracle:
    def __init__(self) -> None:
        self.nodes: dict[int, NodeHistory] = {}

    def node(self, n: int) -> NodeHistory:
        return self.nodes.setdefault(n, NodeHistory())

    def allowed_at(self, n: int, t: int) -> bool:
        history = self.node(n)
        return any(a <= t < a + PERMISSION for a in history.allow_calls)

    def record(
        self, n: int, t: int, kind: str, user_id: int | None, expires_at: int | None
    ) -> bool:
        history = self.node(n)
        if kind == "disable" and expires_at is not None and expires_at <= t:
            return False  # an expiry cut is never counted and never consumes a grant
        if self.allowed_at(n, t):
            return False
        if user_id is not None and history.grants.get(user_id, -1) > t:
            del history.grants[user_id]
            return False
        history.events.append(Event(t, kind, True))
        return True

    def allow(self, n: int, t: int) -> None:
        history = self.node(n)
        history.forgotten_before = len(history.events)
        history.allow_calls.append(t)

    def allow_set(self, n: int, t: int, user_ids: list[int]) -> None:
        for user_id in user_ids:
            self.node(n).grants[user_id] = t + PERMISSION

    def counts(self, n: int, t: int) -> tuple[int, int]:
        history = self.node(n)
        live = [e for e in history.events[history.forgotten_before :] if t - e.t < WINDOW]
        return (
            sum(1 for e in live if e.kind == "delete"),
            sum(1 for e in live if e.kind == "disable"),
        )

    def verdict(
        self, n: int, t: int, active: int, total: int
    ) -> tuple[tuple[TripReason, ...], bool]:
        deletes, disables = self.counts(n, t)
        permitted = self.allowed_at(n, t)
        reasons: list[TripReason] = []
        if not permitted:
            if deletes > max(Fraction(3), Fraction(total, 100)):
                reasons.append(TripReason.MASS_DELETE)
            if disables > max(Fraction(20), Fraction(active, 10)):
                reasons.append(TripReason.MASS_DISABLE)
        return tuple(reasons), permitted


_nodes = st.sampled_from([1, 2])
_uids = st.one_of(st.none(), st.integers(1, 6))
_steps = st.sampled_from([0, 0, 1, 59, 60, 299, 300, 599, 600, 601, 1799, 1800, 1801])
_sizes = st.sampled_from([0, 10, 100, 300, 301, 1000])
_expiry = st.sampled_from(["none", "past", "now", "future"])

operation = st.one_of(
    st.tuples(st.just("advance"), _steps),
    st.tuples(st.just("delete"), _nodes, _uids),
    st.tuples(st.just("delete"), _nodes, _uids),
    st.tuples(st.just("disable"), _nodes, _uids, _expiry),
    st.tuples(st.just("disable"), _nodes, _uids, _expiry),
    st.tuples(st.just("allow"), _nodes),
    st.tuples(st.just("allow_set"), _nodes, st.lists(st.integers(1, 6), max_size=4)),
    st.tuples(st.just("check"), _nodes, _sizes, _sizes),
)


def _expires(kind: str, now: int) -> int | None:
    return {"none": None, "past": now - 1, "now": now, "future": now + 1}[kind]


def run_stream(ops: list[tuple[object, ...]]) -> set[str]:
    """Replay ``ops`` against the guard and the oracle; return what kinds of verdicts occurred."""
    guard = MassChangeGuard()
    oracle = Oracle()
    seen: set[str] = set()
    now = T0
    for op in ops:
        name = op[0]
        if name == "advance":
            now += op[1]  # type: ignore[operator]
        elif name == "delete":
            node, user_id = op[1], op[2]
            got = guard.record_delete(node, now, user_id)  # type: ignore[arg-type]
            assert got is oracle.record(node, now, "delete", user_id, None)  # type: ignore[arg-type]
        elif name == "disable":
            node, user_id, expiry = op[1], op[2], op[3]
            expires_at = _expires(expiry, now)  # type: ignore[arg-type]
            got = guard.record_disable(node, now, expires_at, user_id)  # type: ignore[arg-type]
            assert got is oracle.record(node, now, "disable", user_id, expires_at)  # type: ignore[arg-type]
        elif name == "allow":
            node = op[1]
            assert guard.allow(node, now) == now + PERMISSION  # type: ignore[arg-type]
            oracle.allow(node, now)  # type: ignore[arg-type]
        elif name == "allow_set":
            node, ids = op[1], op[2]
            assert guard.allow_set(node, now, ids) == now + PERMISSION  # type: ignore[arg-type]
            oracle.allow_set(node, now, ids)  # type: ignore[arg-type]
        else:
            node, active, total = op[1], op[2], op[3]
            verdict = guard.check(node, now, active, total)  # type: ignore[arg-type]
            reasons, permitted = oracle.verdict(node, now, active, total)  # type: ignore[arg-type]
            assert verdict.reasons == reasons
            assert verdict.permitted is permitted
            assert (verdict.deletes, verdict.disables) == oracle.counts(node, now)  # type: ignore[arg-type]
            seen.update(r.value for r in reasons)
            if permitted:
                seen.add("permitted")
            if not reasons:
                seen.add("ok")
        for node in (1, 2):
            counts = guard.counts(node, now)
            assert (counts.deletes, counts.disables) == oracle.counts(node, now)
            assert guard.is_allowed(node, now) is oracle.allowed_at(node, now)
            live = {uid for uid, until in oracle.node(node).grants.items() if until > now}
            assert guard.granted_ids(node, now) == live
    return seen


@given(ops=st.lists(operation, min_size=1, max_size=90))
@PROP
def test_guard_matches_the_history_oracle(ops: list[tuple[object, ...]]) -> None:
    run_stream(ops)


def test_dense_seeded_streams_reach_every_verdict() -> None:
    """Hypothesis streams are short; these are long and dense enough to trip both thresholds."""
    rng = random.Random(20261021)
    seen: set[str] = set()
    for _ in range(150):
        ops: list[tuple[object, ...]] = []
        for _ in range(160):
            pick = rng.random()
            node = rng.choice([1, 1, 1, 2])
            uid = rng.choice([None, None, None, None, 1, 2, 3, 4, 5, 6])
            if pick < 0.10:
                ops.append(("advance", rng.choice([0, 0, 1, 5, 30, 60, 300, 599, 600, 1800])))
            elif pick < 0.20:
                ops.append(("delete", node, uid))
            elif pick < 0.85:
                ops.append(("disable", node, uid, rng.choice(["none", "none", "future", "past"])))
            elif pick < 0.88:
                ops.append(("allow", node))
            elif pick < 0.91:
                ids = [rng.randint(1, 6) for _ in range(rng.randint(0, 4))]
                ops.append(("allow_set", node, ids))
            else:
                sizes = (rng.choice([0, 10, 100, 300]), rng.choice([0, 100, 300]))
                ops.append(("check", node, *sizes))
        seen |= run_stream(ops)
    assert seen == {"mass_delete", "mass_disable", "permitted", "ok"}


def test_oracle_agrees_with_the_documented_examples() -> None:
    """A few hand-checked streams, so the oracle itself is pinned."""
    oracle = Oracle()
    for i in range(4):
        oracle.record(1, T0 + i, "delete", None, None)
    assert oracle.verdict(1, T0 + 3, 100, 100)[0] == (TripReason.MASS_DELETE,)
    assert oracle.verdict(1, T0 + 600, 100, 100)[0] == ()  # the first left the window: 3 remain
    oracle.allow(1, T0 + 10)
    assert oracle.counts(1, T0 + 10) == (0, 0)
    assert oracle.allowed_at(1, T0 + 10 + PERMISSION - 1)
    assert not oracle.allowed_at(1, T0 + 10 + PERMISSION)
