"""Contract of the algorithm modules: the pure ones do no I/O, the writer never commits."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

import mtpanel.domain.devices as devices_module
import mtpanel.domain.ipnorm as ipnorm_module
import mtpanel.domain.tick_writer as tick_writer_module
import mtpanel.domain.traffic as traffic_module
from mtpanel.db.models import DeviceOverage, IpPresence, UserDaily
from mtpanel.domain.devices import DeviceTracker
from mtpanel.domain.tick_writer import record_traffic, write_tick
from tests.unit.test_tick_writer_support import T0, add_node, add_plan, add_user, keys

PURE = [devices_module, ipnorm_module, traffic_module]
ALL = [*PURE, tick_writer_module]

#: Anything that reaches outside the process or reads the clock.
IO_MODULES = {
    "time",
    "datetime",
    "random",
    "secrets",
    "os",
    "socket",
    "subprocess",
    "urllib",
    "httpx",
    "requests",
    "asyncio",
    "logging",
    "pathlib",
    "shutil",
    "sqlite3",
}
CLOCK_CALLS = {"now", "utcnow", "today", "time", "monotonic", "perf_counter", "sleep"}


def _tree(module: object) -> ast.Module:
    return ast.parse(Path(module.__file__).read_text(encoding="utf-8"))  # type: ignore[attr-defined]


def _imports(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def _called(tree: ast.Module) -> set[str]:
    return {
        node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
    }


@pytest.mark.parametrize("module", ALL, ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_no_io_modules_are_imported(module: object) -> None:
    roots = {name.split(".")[0] for name in _imports(_tree(module))}
    assert roots.isdisjoint(IO_MODULES)


@pytest.mark.parametrize("module", ALL, ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_nothing_prints_logs_commits_or_reads_the_clock(module: object) -> None:
    called = _called(_tree(module))
    assert "print" not in called  # secrets and addresses must not reach output
    assert "commit" not in called  # the caller owns the transaction
    assert called.isdisjoint(CLOCK_CALLS)  # time arrives as an argument


@pytest.mark.parametrize("module", PURE, ids=lambda m: m.__name__.rsplit(".", 1)[-1])
def test_pure_modules_do_not_touch_the_database_or_sqlalchemy(module: object) -> None:
    roots = {name.split(".")[0] for name in _imports(_tree(module))}
    assert "sqlalchemy" not in roots
    assert not any(name.startswith("mtpanel.db") for name in _imports(_tree(module)))


def test_the_tracker_is_deterministic() -> None:
    def play() -> list[object]:
        tracker = DeviceTracker()
        out: list[object] = []
        for i in range(14):
            sets = {1: {1: keys("a", "b"), 2: keys("c")}, 2: {1: keys("b")} if i % 5 else None}
            out.append(tracker.observe_tick(T0 + i * 60, sets))
        return out

    assert play() == play()


async def test_write_tick_and_record_traffic_never_commit(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    plan = await add_plan(session, devices=2)
    user = await add_user(session, "alice", plan)
    node = await add_node(session)

    async def forbidden_commit(self: AsyncSession) -> None:  # pragma: no cover - must not run
        raise AssertionError("a writer committed")

    monkeypatch.setattr(AsyncSession, "commit", forbidden_commit)
    tracker = DeviceTracker()
    sets = {node: {user: keys("a", "b", "c")}}
    for i in range(12):
        tick = tracker.observe_tick(T0 + i * 60, sets)
        result = await write_tick(session, tick.t, tick, presence={node: {user: {"a": "a"}}})
        assert result.applied
    await record_traffic(session, node, T0, {user: 10}, proc_started_before=5, proc_started_after=5)
    await record_traffic(
        session, node, T0 + 300, {user: 50}, proc_started_before=5, proc_started_after=5
    )
    assert session.in_transaction()
    await session.rollback()
    for model in (IpPresence, UserDaily, DeviceOverage):
        assert (await session.scalar(select(func.count()).select_from(model))) == 0
