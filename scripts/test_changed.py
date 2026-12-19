"""Run only the tests that belong to the files changed since a base ref (fast feedback).

Usage: python scripts/test_changed.py [--base REF] [--print] [-- extra pytest args]

Mapping: a changed ``src/mtpanel/<pkg>/<stem>.py`` selects every ``tests/**/test_*<stem>*.py``;
a changed ``tests/**/test_*.py`` selects itself; a changed ``conftest.py``/``tests/support`` or
``tests/integration/fake_telemt`` selects the whole ``tests/unit`` tree. A changed template
selects the tests named after its directory. The full suite belongs in CI (``make test``) or in
chunks (``make test-chunks``); this is only the quick loop.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def changed_files(base: str) -> list[str]:
    def git(*args: str) -> list[str]:
        out = subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        return [line for line in out.stdout.splitlines() if line]

    names = set(git("diff", "--name-only", base)) | set(git("diff", "--name-only"))
    names |= set(git("ls-files", "--others", "--exclude-standard"))
    return sorted(names)


def select(files: list[str]) -> list[str]:
    tests = sorted(ROOT.glob("tests/**/test_*.py"))
    picked: set[str] = set()
    for name in files:
        path = Path(name)
        if not name.endswith((".py", ".html", ".css", ".js", ".j2", ".sh", ".tmpl")):
            continue
        if name.startswith("tests/") and path.name.startswith("test_") and (ROOT / name).exists():
            picked.add(name)
            continue
        if name.endswith("conftest.py") or name.startswith(
            ("tests/support", "tests/integration/fake_telemt")
        ):
            picked.update(str(t.relative_to(ROOT)) for t in (ROOT / "tests/unit").glob("test_*.py"))
            continue
        stem = path.stem.split(".")[0]
        if path.suffix in {".html"}:
            stem = path.parent.name
        if len(stem) < 3 or stem == "__init__":
            continue
        picked.update(str(t.relative_to(ROOT)) for t in tests if stem in t.stem)
    return sorted(picked)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        "--base", default="HEAD", help="ref to diff against (default HEAD = uncommitted work)"
    )
    parser.add_argument("--print", action="store_true", dest="only_print")
    args, extra = parser.parse_known_args()
    extra = [a for a in extra if a != "--"]
    selected = select(changed_files(args.base))
    if not selected:
        print("no tests map to the changed files (nothing to run)")
        return 0
    print(f"{len(selected)} test files selected")
    if args.only_print:
        print("\n".join(selected))
        return 0
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-o",
        "addopts=",
        "-p",
        "no:cacheprovider",
        "-q",
        *extra,
        *selected,
    ]
    return subprocess.run(cmd, cwd=ROOT, check=False).returncode  # noqa: S603


if __name__ == "__main__":
    raise SystemExit(main())
