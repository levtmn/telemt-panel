"""Contract of the node-sync logic modules: pure, deterministic, no globals, a tidy ``__all__``.

``desired``, ``diff``, ``classify`` and ``guard`` take their inputs as arguments and their time as
an integer. They never read a clock, touch the network, a file or the database, never print or log
(a user secret travels through them), and hold no module-level mutable state.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import ModuleType

import pytest

import mtpanel.domain.classify as classify_module
import mtpanel.domain.desired as desired_module
import mtpanel.domain.diff as diff_module
import mtpanel.domain.guard as guard_module

MODULES = [desired_module, diff_module, classify_module, guard_module]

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
    "threading",
    "logging",
    "pathlib",
    "shutil",
    "sqlite3",
    "sqlalchemy",
}
CLOCK_CALLS = {"now", "utcnow", "today", "time", "monotonic", "perf_counter", "sleep", "urandom"}
IO_CALLS = {"print", "open", "commit", "flush", "write", "read_text", "write_text", "getLogger"}
#: The only part of the database package the pure logic may use: the enum values.
ALLOWED_DB = {"mtpanel.db.enums"}


def _tree(module: ModuleType) -> ast.Module:
    assert module.__file__ is not None
    return ast.parse(Path(module.__file__).read_text(encoding="utf-8"))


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


def _id(module: ModuleType) -> str:
    return module.__name__.rsplit(".", 1)[-1]


@pytest.mark.parametrize("module", MODULES, ids=_id)
def test_no_io_modules_are_imported(module: ModuleType) -> None:
    imports = _imports(_tree(module))
    assert {name.split(".")[0] for name in imports}.isdisjoint(IO_MODULES)
    db = {name for name in imports if name == "mtpanel.db" or name.startswith("mtpanel.db.")}
    assert db <= ALLOWED_DB


@pytest.mark.parametrize("module", MODULES, ids=_id)
def test_nothing_prints_logs_commits_or_reads_the_clock(module: ModuleType) -> None:
    called = _called(_tree(module))
    assert called.isdisjoint(CLOCK_CALLS)  # time arrives as an argument
    assert called.isdisjoint(IO_CALLS)  # secrets must not reach output; the caller owns the tx


@pytest.mark.parametrize("module", MODULES, ids=_id)
def test_no_global_statements_and_no_module_level_mutable_state(module: ModuleType) -> None:
    tree = _tree(module)
    assert not [node for node in ast.walk(tree) if isinstance(node, ast.Global)]
    for node in tree.body:
        if isinstance(node, ast.Assign | ast.AnnAssign) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
                continue
            assert not isinstance(node.value, ast.Dict | ast.List | ast.Set), ast.dump(node)


@pytest.mark.parametrize("module", MODULES, ids=_id)
def test_all_lists_exactly_the_public_names(module: ModuleType) -> None:
    exported = list(module.__all__)
    assert len(exported) == len(set(exported))
    for name in exported:
        assert hasattr(module, name), name
    tree = _tree(module)
    defined = {
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef | ast.FunctionDef) and not node.name.startswith("_")
    }
    defined |= {
        target.id
        for node in tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name) and target.id.isupper() and not target.id.startswith("_")
    }
    defined |= {
        node.target.id
        for node in tree.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and not node.target.id.startswith("_")
        and node.target.id.isupper()
    }
    defined |= {
        node.name.id
        for node in tree.body
        if isinstance(node, ast.TypeAlias) and not node.name.id.startswith("_")
    }
    assert defined <= set(exported), sorted(defined - set(exported))


def test_the_public_api_is_importable_from_one_place_each() -> None:
    from mtpanel.domain.classify import classify, observe_gate, summarize
    from mtpanel.domain.desired import desired, desired_hash
    from mtpanel.domain.diff import apply, mutation_to_request, plan_mutation
    from mtpanel.domain.guard import MassChangeGuard, clock_guard, global_pause_needed

    for fn in (
        classify,
        observe_gate,
        summarize,
        desired,
        desired_hash,
        apply,
        mutation_to_request,
        plan_mutation,
        clock_guard,
        global_pause_needed,
    ):
        assert callable(fn)
    assert MassChangeGuard().check(1, 0, 0, 0).ok
