"""Edge cases of ``mtpanel admin list`` found by mutation testing."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from tests.unit.test_auth_cli import create, invoke
from tests.unit.test_web_harness import fast_argon2  # noqa: F401  (autouse fixture)

LONG_AGO = 1_000_000_000  # 2001
FAR_FUTURE = 4_102_444_800  # 2100: independent of the wall clock the CLI reads


def set_lock(db: Path, name: str, until: int | None) -> None:
    conn = sqlite3.connect(db)
    try:
        conn.execute("UPDATE admins SET locked_until = ? WHERE username = ?", (until, name))
        conn.commit()
    finally:
        conn.close()


def test_list_shows_only_a_lock_that_is_still_in_force(migrated_db_path: Path) -> None:
    for name in ("alice", "bob", "carol"):
        create(migrated_db_path, name)
    set_lock(migrated_db_path, "alice", FAR_FUTURE)
    set_lock(migrated_db_path, "bob", LONG_AGO)  # expired: the account works again
    code, output = invoke(migrated_db_path, "list")
    assert code == 0, output
    flags = {
        line.split()[1]: line.split()[-2]
        for line in output.splitlines()
        if line.split()[:1] and line.split()[0].isdigit()
    }
    assert flags == {"alice": "yes", "bob": "no", "carol": "no"}
