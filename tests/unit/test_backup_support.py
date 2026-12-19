"""Helpers shared by the ``test_backup_*`` and ``test_restore_*`` modules, plus their own tests.

It lives under ``tests/unit/test_backup_*.py`` (the glob this package owns) but only holds
factories: real age keys, a settings object whose paths all live under ``tmp_path``, a seeded
database, planted backup files and rows (for retention tests), and a content checksum of every
table (for restore round trips).
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from contextlib import closing
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from pyrage import x25519
from sqlalchemy.ext.asyncio import async_sessionmaker

from mtpanel.config import Backup as BackupSection
from mtpanel.config import Paths, Settings
from mtpanel.db.engine import write_tx
from mtpanel.db.models import Setting
from mtpanel.domain import audit
from mtpanel.domain import backup as backup_domain
from mtpanel.domain import plans as plans_domain
from mtpanel.domain import users as users_domain
from mtpanel.timeutil import FakeClock

#: Obviously fake 32-hex user secrets (never real ones).
SECRETS = (
    "00112233445566778899aabbccddeeff",
    "ffeeddccbbaa99887766554433221100",
    "0123456789abcdef0123456789abcdef",
)

#: 2026-10-07 06:00:00Z (09:00 Moscow): the "now" of every backup test.
START = datetime(2026, 10, 7, 6, 0, 0, tzinfo=UTC)
START_NAME_STAMP = "20261007T060000Z"

HOUR = 3600
DAY = 86400


@dataclass(frozen=True)
class AgeKey:
    """A real age X25519 key pair; ``identity_file`` is written like ``age-keygen`` does."""

    identity: Any
    public: str
    identity_file: Path
    secret: str


def make_key(directory: Path, name: str = "key.txt") -> AgeKey:
    identity = x25519.Identity.generate()
    public = str(identity.to_public())
    secret = str(identity)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(f"# created for tests\n# public key: {public}\n{secret}\n", encoding="utf-8")
    path.chmod(0o600)
    return AgeKey(identity=identity, public=public, identity_file=path, secret=secret)


@dataclass
class BackupEnv:
    """Everything a backup test needs; all paths live under ``tmp_path``."""

    tmp_path: Path
    db_path: Path
    settings: Settings
    keys: list[AgeKey]
    clock: FakeClock = field(default_factory=lambda: FakeClock(START))

    @property
    def key(self) -> AgeKey:
        return self.keys[0]

    @property
    def state_dir(self) -> Path:
        return self.settings.paths.state_dir

    @property
    def backups_dir(self) -> Path:
        return self.settings.paths.backups_dir

    @property
    def snapshots_dir(self) -> Path:
        return backup_domain.private_snapshots_dir(self.settings)

    def with_backup(self, **changes: Any) -> Settings:
        """A copy of the settings with some ``[backup]`` fields replaced."""
        section = self.settings.backup.model_copy(update=changes)
        return self.settings.model_copy(update={"backup": section})


def make_env(tmp_path: Path, db_path: Path, *, recipients: int = 1) -> BackupEnv:
    """``db_path`` must be ``tmp_path / "mtpanel.db"`` (the ``migrated_db_path`` fixture)."""
    assert db_path == tmp_path / "mtpanel.db"
    keys = [make_key(tmp_path / "keys", f"key{i}.txt") for i in range(max(recipients, 1))]
    settings = Settings(
        env="dev",
        base_url="http://127.0.0.1:8000",
        paths=Paths(state_dir=tmp_path),
        backup=BackupSection(age_recipients=[k.public for k in keys[:recipients]]),
    )
    return BackupEnv(tmp_path=tmp_path, db_path=db_path, settings=settings, keys=keys)


async def seed_database(sm: async_sessionmaker[Any], *, users: int = 3) -> None:
    """Rows in several tables (plans, users, periods, settings, audit_log), secrets included."""
    clock = FakeClock(START)
    async with write_tx(sm) as session:
        plan = await plans_domain.create_plan(
            session,
            actor="admin:1",
            code="paid-1",
            name="Платный (1 мес)",
            kind="paid",
            devices=3,
            period_unit="month",
            period_count=1,
            price_minor=30000,
            clock=clock,
        )
        for i in range(users):
            await users_domain.create_user(
                session,
                actor="admin:1",
                username=f"user{i}",
                display_name=f"Пользователь {i}",
                plan_id=plan.id,
                expires_on=date(2026, 12, 31),
                secret=SECRETS[i % len(SECRETS)] if i < len(SECRETS) else f"{i:032x}",
                clock=clock,
            )
        session.add(Setting(key="seed.note", value_json='"hello"', updated_at=1, updated_by="test"))
        for i in range(40):
            await audit.record(
                session,
                actor="admin:1",
                action="seed.event",
                summary=f"событие {i}",
                diff={"n": i},
                now=int(START.timestamp()) + i,
            )


# --- reading the database with plain sqlite3 (independent of the code under test) --------------


def table_checksums(db_path: Path) -> dict[str, tuple[int, str]]:
    """``{table: (row count, sha256 of the sorted row reprs)}`` for every table."""
    with closing(sqlite3.connect(db_path, timeout=5, isolation_level=None)) as conn:
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name"
            )
        ]
        result: dict[str, tuple[int, str]] = {}
        for table in tables:
            rows = sorted(repr(tuple(r)) for r in conn.execute(f'SELECT * FROM "{table}"'))
            digest = hashlib.sha256("\n".join(rows).encode("utf-8")).hexdigest()
            result[table] = (len(rows), digest)
    return result


def table_rows(db_path: Path, table: str) -> list[tuple[Any, ...]]:
    with closing(sqlite3.connect(db_path, timeout=5, isolation_level=None)) as conn:
        return [tuple(r) for r in conn.execute(f'SELECT * FROM "{table}" ORDER BY 1')]


def column_values(db_path: Path, table: str, column: str) -> list[Any]:
    """Every value of one column, ordered by rowid."""
    with closing(sqlite3.connect(db_path, timeout=5, isolation_level=None)) as conn:
        return [r[0] for r in conn.execute(f'SELECT "{column}" FROM "{table}" ORDER BY rowid')]


def backup_rows(db_path: Path) -> list[dict[str, Any]]:
    with closing(sqlite3.connect(db_path, timeout=5, isolation_level=None)) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM backups ORDER BY id")]


def audit_rows(db_path: Path, action: str | None = None) -> list[dict[str, Any]]:
    with closing(sqlite3.connect(db_path, timeout=5, isolation_level=None)) as conn:
        conn.row_factory = sqlite3.Row
        if action is None:
            cursor = conn.execute("SELECT * FROM audit_log ORDER BY id")
        else:
            cursor = conn.execute("SELECT * FROM audit_log WHERE action = ? ORDER BY id", (action,))
        return [dict(r) for r in cursor]


def setting_value(db_path: Path, key: str) -> str | None:
    with closing(sqlite3.connect(db_path, timeout=5, isolation_level=None)) as conn:
        row = conn.execute("SELECT value_json FROM settings WHERE key = ?", (key,)).fetchone()
    return None if row is None else row[0]


def put(path: Path, data: bytes = b"") -> Path:
    """Create ``path`` (and its parents) holding ``data``; sync, so async tests may call it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def file_bytes(path: Path) -> bytes:
    return path.read_bytes()


def is_dir(path: Path) -> bool:
    return path.is_dir()


def exists(path: Path) -> bool:
    return path.exists()


def make_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def link_to(path: Path, destination: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(destination)
    return path


def dir_contents(directory: Path) -> dict[str, bytes | None]:
    """``{name: bytes}`` of the regular files in ``directory`` (``None`` for anything else)."""
    return {p.name: (p.read_bytes() if p.is_file() else None) for p in directory.iterdir()}


def mode_of(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def leftover_workdirs(directory: Path) -> list[str]:
    """Work directories of a backup/verify run left in ``directory`` (must always be empty)."""
    return sorted(p.name for p in directory.glob(".backup-*"))


def listing(directory: Path) -> list[str]:
    """Names in ``directory`` including hidden ones (``.part`` files); [] if it does not exist."""
    return sorted(p.name for p in directory.iterdir()) if directory.exists() else []


def plant_backup(
    env: BackupEnv,
    *,
    kind: str,
    ts: int,
    status: str = "ok",
    encrypted: bool = True,
    with_file: bool = True,
    local_name: str | None = None,
) -> tuple[int, Path | None]:
    """Insert a ``backups`` row and (optionally) a file named by the scheme; returns (id, path).

    The file content is fake (retention never reads it). ``local_name`` overrides the file name
    recorded in ``local_path`` (to test rows that point at foreign names).
    """
    name = backup_domain.backup_filename(kind, ts, encrypted=encrypted)
    directory = env.backups_dir if encrypted else env.snapshots_dir
    path: Path | None = None
    if with_file:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / name
        path.write_bytes(backup_domain.AGE_MAGIC + b"\nfake backup body\n")
        path.chmod(0o640 if encrypted else 0o600)
    recorded = str(directory / (local_name or name)) if status == "ok" else None
    with closing(sqlite3.connect(env.db_path, timeout=5, isolation_level=None)) as conn:
        cursor = conn.execute(
            "INSERT INTO backups (kind, started_at, finished_at, local_path, size_bytes, "
            "integrity_ok, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (kind, ts, ts + 5, recorded, 30, 1 if status == "ok" else None, status),
        )
        row_id = cursor.lastrowid
    assert row_id is not None
    return row_id, path


# --- tests of the helpers themselves --------------------------------------------------------------


def test_make_key_writes_an_age_keygen_style_file(tmp_path: Path) -> None:
    key = make_key(tmp_path)
    assert key.public.startswith("age1")
    assert key.secret.startswith("AGE-SECRET-KEY-1")
    assert mode_of(key.identity_file) == 0o600
    [identity] = backup_domain.load_identities(key.identity_file)
    assert str(identity.to_public()) == key.public


def test_table_checksums_detect_changes(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE t (a INTEGER, b TEXT)")
        conn.execute("INSERT INTO t VALUES (1, 'x'), (2, 'y')")
        conn.commit()
    before = table_checksums(db)
    assert before["t"][0] == 2
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("UPDATE t SET b = 'z' WHERE a = 2")
        conn.commit()
    after = table_checksums(db)
    assert after["t"][0] == 2
    assert after["t"][1] != before["t"][1]
