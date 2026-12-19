"""Static properties of the node helper script: stdlib only, Python 3.11 syntax, no shell."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import ast
import os
import shutil
import stat
import subprocess
import sys

import pytest

from tests.integration.node_helper.support import HELPER, REPO

SOURCE = HELPER.read_text(encoding="utf-8")
TREE = ast.parse(SOURCE)


def test_helper_exists_and_is_executable() -> None:
    assert HELPER.is_file()
    mode = HELPER.stat().st_mode
    assert mode & stat.S_IXUSR and mode & stat.S_IXGRP and mode & stat.S_IXOTH


def test_helper_mode_is_0755_in_the_git_index_when_tracked() -> None:
    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not installed")
    out = subprocess.run(  # noqa: S603
        [git, "ls-files", "-s", "--", "deploy/node/mtpanel-node"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    if not out.strip():
        pytest.skip("the helper is not in the git index yet")
    assert out.split()[0] == "100755"


def test_shebang_is_python3() -> None:
    assert SOURCE.splitlines()[0] == "#!/usr/bin/env python3"


def test_compiles_with_this_python() -> None:
    compile(SOURCE, str(HELPER), "exec")


def test_py_compile_cli(tmp_path: object) -> None:
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "py_compile", str(HELPER)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    # py_compile writes a __pycache__ next to the script: keep the tree clean.
    shutil.rmtree(HELPER.parent / "__pycache__", ignore_errors=True)


def test_parses_as_python_311_syntax() -> None:
    # feature_version only lowers the grammar the parser accepts: 3.12-only syntax (PEP 695 type
    # statements / generics, PEP 701 f-strings) would raise here.
    ast.parse(SOURCE, feature_version=(3, 11))


def test_runs_under_python_311_when_available() -> None:
    python311 = shutil.which("python3.11")
    if python311 is None:
        pytest.skip("python3.11 is not installed")
    out = subprocess.run(  # noqa: S603
        [python311, str(HELPER), "--version"], capture_output=True, text=True, check=False
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.startswith("mtpanel-node ")


def _imported_modules() -> set[str]:
    names: set[str] = set()
    for node in ast.walk(TREE):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative import in a standalone script"
            assert node.module is not None
            names.add(node.module.split(".")[0])
    return names


def test_imports_only_the_standard_library() -> None:
    stdlib = set(sys.stdlib_module_names)
    names = _imported_modules()
    assert names, "the helper imports nothing?"
    assert names <= stdlib, sorted(names - stdlib)


def test_does_not_import_from_mtpanel() -> None:
    assert "mtpanel" not in _imported_modules()
    assert "import mtpanel" not in SOURCE


def test_no_shell_and_no_dynamic_code() -> None:
    bare = {"eval", "exec", "compile", "__import__"}
    attrs = {"system", "popen", "spawnv", "spawnl", "spawnvp", "startfile"}
    for node in ast.walk(TREE):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in bare, func.id
            elif isinstance(func, ast.Attribute):
                assert func.attr not in attrs, func.attr
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    assert isinstance(keyword.value, ast.Constant)
                    assert keyword.value.value is False


def test_only_run_cmd_spawns_processes() -> None:
    """subprocess.Popen/run is called from exactly one function."""
    callers: set[str] = set()
    for fn in ast.walk(TREE):
        if not isinstance(fn, ast.FunctionDef):
            continue
        for node in ast.walk(fn):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
                and node.func.attr in {"Popen", "run", "call", "check_call", "check_output"}
            ):
                callers.add(fn.name)
    assert callers == {"run_cmd"}


def test_no_os_exec_family() -> None:
    for node in ast.walk(TREE):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id == "os":
                assert not node.attr.startswith(("exec", "spawn", "system", "popen"))


def test_no_f_string_reuses_its_own_quote_character() -> None:
    """PEP 701 (3.12) allows it; 3.11 does not. ast.parse(feature_version) cannot see this."""
    python311 = shutil.which("python3.11")
    if python311 is None:
        pytest.skip("python3.11 is not installed")
    out = subprocess.run(  # noqa: S603
        [python311, "-c", f"import ast,sys; ast.parse(open({str(HELPER)!r}).read())"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert out.returncode == 0, out.stderr


def test_helper_version_is_a_dotted_triple() -> None:
    import re

    match = re.search(r'^HELPER_VERSION = "([^"]+)"$', SOURCE, re.M)
    assert match is not None
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", match.group(1))


def test_script_is_not_world_writable() -> None:
    assert not os.stat(HELPER).st_mode & stat.S_IWOTH
