"""``verify_backup`` and ``restore_backup``: round trips, refusals, failure paths, cleanup."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Any

import pyrage
import pytest
import zstandard
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from mtpanel.db import maintenance, migrate
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.db.models import Backup, User
from mtpanel.domain import backup as backup_domain
from mtpanel.domain import restore as restore_domain
from mtpanel.domain.backup import (
    BackupError,
    BackupIntegrityError,
    DecryptionError,
    InvalidBackupFileError,
    TargetExistsError,
    create_backup,
    restore_backup,
    verify_backup,
)
from mtpanel.timeutil import FakeClock
from tests.unit.test_backup_support import (
    SECRETS,
    START,
    AgeKey,
    BackupEnv,
    audit_rows,
    backup_rows,
    column_values,
    dir_contents,
    exists,
    file_bytes,
    is_dir,
    link_to,
    listing,
    make_dir,
    make_env,
    make_key,
    mode_of,
    put,
    seed_database,
    setting_value,
    table_checksums,
    table_rows,
)

NOW = int(START.timestamp())


@pytest.fixture
def env(tmp_path: Path, migrated_db_path: Path) -> BackupEnv:
    return make_env(tmp_path, migrated_db_path)


@pytest.fixture
def target(tmp_path: Path) -> Path:
    """A restore target in its own directory (so leftovers next to it are easy to spot)."""
    return tmp_path / "restored" / "mtpanel.db"


# --- helpers ------------------------------------------------------------------------------------


def _craft(
    path: Path,
    key: AgeKey | None,
    plaintext: bytes,
    *,
    compress: bool = True,
    suffix: bytes = b"",
) -> Path:
    """Write a hand-made backup file: ``[age(]zstd(plaintext)[)]`` (for malformed-file tests)."""
    body = zstandard.ZstdCompressor().compress(plaintext) if compress else plaintext
    body += suffix
    if key is not None:
        body = pyrage.encrypt(body, [key.identity.to_public()])
    path.write_bytes(body)
    return path


def _sqlite_bytes(directory: Path) -> bytes:
    """A tiny but valid SQLite database file (no panel schema)."""
    db = directory / "tiny.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE t (a INTEGER)")
        conn.execute("INSERT INTO t VALUES (1)")
        conn.commit()
    return db.read_bytes()


def _pragma(db: Path, pragma: str) -> Any:
    with closing(sqlite3.connect(db)) as conn:
        row = conn.execute(f"PRAGMA {pragma}").fetchone()
    return None if row is None else row[0]


async def _backup_of_seeded_db(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], *, kind: str = "hourly"
) -> backup_domain.BackupResult:
    await seed_database(sessionmaker)
    return await create_backup(env.settings, kind=kind, clock=env.clock, sessionmaker=sessionmaker)


# --- verify: the good path ----------------------------------------------------------------------


async def test_verify_reports_row_counts_and_schema_revision(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], tmp_path: Path
) -> None:
    result = await _backup_of_seeded_db(env, sessionmaker)
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    verified = verify_backup(result.path, env.key.identity_file, tmp_dir=scratch)

    assert verified.row_counts == dict(result.row_counts)
    assert verified.row_counts["users"] == 3
    assert verified.schema_revision == migrate.head_revision()
    assert verified.encrypted is True
    assert verified.db_size_bytes > 0
    assert listing(scratch) == []  # the decrypted plaintext is gone


async def test_verify_accepts_parsed_identities_and_a_multi_key_file(
    env: BackupEnv, tmp_path: Path
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    identities = backup_domain.load_identities(env.key.identity_file)
    assert verify_backup(result.path, identities).row_counts
    other = make_key(tmp_path / "other", "other.txt")
    both = tmp_path / "both.txt"
    both.write_text(f"{other.secret}\n# comment\n\n{env.key.secret}\n", encoding="utf-8")
    assert verify_backup(result.path, both).row_counts == dict(result.row_counts)


async def test_verify_uses_the_system_temp_dir_and_cleans_it(
    env: BackupEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    system_tmp = tmp_path / "systmp"
    system_tmp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(system_tmp))
    verify_backup(result.path, env.key.identity_file)
    assert listing(system_tmp) == []
    with pytest.raises(DecryptionError):
        verify_backup(result.path, make_key(tmp_path / "x", "x.txt").identity_file)
    assert listing(system_tmp) == []


async def test_verify_does_not_modify_the_backup_file(env: BackupEnv) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    before = result.path.read_bytes()
    verify_backup(result.path, env.key.identity_file)
    assert result.path.read_bytes() == before
    assert mode_of(result.path) == 0o640


# --- verify: refusals ---------------------------------------------------------------------------


async def test_decrypting_with_the_wrong_identity_fails_cleanly(
    env: BackupEnv, tmp_path: Path
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    wrong = make_key(tmp_path / "wrong", "wrong.txt")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    with pytest.raises(DecryptionError, match="cannot decrypt") as excinfo:
        verify_backup(result.path, wrong.identity_file, tmp_dir=scratch)
    assert listing(scratch) == []
    assert wrong.secret not in str(excinfo.value)
    assert env.key.secret not in str(excinfo.value)


async def test_an_encrypted_backup_needs_an_identity(env: BackupEnv) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    with pytest.raises(DecryptionError, match="identity"):
        verify_backup(result.path)


async def test_truncated_ciphertext_is_reported_as_a_decryption_error(
    env: BackupEnv, tmp_path: Path
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    data = result.path.read_bytes()
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    for keep in (len(data) - 40, len(data) // 2, 200):
        cut = tmp_path / f"cut{keep}.sqlite.zst.age"
        cut.write_bytes(data[:keep])
        with pytest.raises(BackupError):
            verify_backup(cut, env.key.identity_file, tmp_dir=scratch)
    assert listing(scratch) == []


async def test_a_flipped_byte_is_detected(env: BackupEnv, tmp_path: Path) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    data = bytearray(result.path.read_bytes())
    data[len(data) // 2] ^= 0x01
    tampered = tmp_path / "tampered.sqlite.zst.age"
    tampered.write_bytes(bytes(data))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    with pytest.raises(DecryptionError):
        verify_backup(tampered, env.key.identity_file, tmp_dir=scratch)
    assert listing(scratch) == []


@pytest.mark.parametrize("junk", [b"", b"not an age file at all", b"\x00" * 64, b"age-encryption"])
async def test_files_that_are_not_backups_are_rejected(
    env: BackupEnv, tmp_path: Path, junk: bytes
) -> None:
    path = tmp_path / "junk.sqlite.zst.age"
    path.write_bytes(junk)
    with pytest.raises(InvalidBackupFileError, match="neither an age file nor a zstd file"):
        verify_backup(path, env.key.identity_file)


async def test_a_missing_file_or_a_directory_is_an_invalid_backup(
    env: BackupEnv, tmp_path: Path
) -> None:
    with pytest.raises(InvalidBackupFileError, match="cannot read"):
        verify_backup(tmp_path / "nope.sqlite.zst.age", env.key.identity_file)
    with pytest.raises(InvalidBackupFileError, match="cannot read"):
        verify_backup(tmp_path, env.key.identity_file)


async def test_age_file_with_a_damaged_header_is_rejected(env: BackupEnv, tmp_path: Path) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    data = bytearray(result.path.read_bytes())
    data[60] ^= 0xFF  # inside the recipient stanza
    path = tmp_path / "hdr.sqlite.zst.age"
    path.write_bytes(bytes(data))
    with pytest.raises(BackupError):
        verify_backup(path, env.key.identity_file)


async def test_encrypted_content_that_is_not_zstd_is_rejected(
    env: BackupEnv, tmp_path: Path
) -> None:
    path = _craft(tmp_path / "a.sqlite.zst.age", env.key, b"this is not zstd", compress=False)
    with pytest.raises(InvalidBackupFileError, match="zstd"):
        verify_backup(path, env.key.identity_file)


async def test_a_truncated_zstd_stream_is_rejected(env: BackupEnv, tmp_path: Path) -> None:
    frame = zstandard.ZstdCompressor().compress(_sqlite_bytes(tmp_path))
    body = pyrage.encrypt(frame[: len(frame) - 6], [env.key.identity.to_public()])
    path = tmp_path / "t.sqlite.zst.age"
    path.write_bytes(body)
    with pytest.raises(InvalidBackupFileError, match="truncated"):
        verify_backup(path, env.key.identity_file)


async def test_data_after_the_zstd_frame_is_rejected(env: BackupEnv, tmp_path: Path) -> None:
    path = _craft(
        tmp_path / "x.sqlite.zst.age", env.key, _sqlite_bytes(tmp_path), suffix=b"appended junk"
    )
    with pytest.raises(InvalidBackupFileError, match="unexpected data"):
        verify_backup(path, env.key.identity_file)


async def test_content_that_is_not_a_database_is_an_integrity_error(
    env: BackupEnv, tmp_path: Path
) -> None:
    path = _craft(tmp_path / "x.sqlite.zst.age", env.key, b"hello, I am not a database" * 100)
    with pytest.raises(BackupIntegrityError, match="not a usable SQLite database"):
        verify_backup(path, env.key.identity_file)


async def test_an_empty_database_does_not_verify(env: BackupEnv, tmp_path: Path) -> None:
    """SQLite calls a zero-byte file healthy; a backup of nothing must not pass for one."""
    path = _craft(tmp_path / "empty.sqlite.zst.age", env.key, b"")
    with pytest.raises(BackupIntegrityError, match="no tables"):
        verify_backup(path, env.key.identity_file)


async def test_a_database_with_a_failing_integrity_check_does_not_verify(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], tmp_path: Path
) -> None:
    await seed_database(sessionmaker)
    snapshot = maintenance.vacuum_into(env.db_path, tmp_path / "snap.db")
    with snapshot.open("r+b") as fh:
        fh.seek(4096 * 5)
        fh.write(b"\xff" * 8192)
    path = _craft(tmp_path / "bad.sqlite.zst.age", env.key, snapshot.read_bytes())
    with pytest.raises(BackupIntegrityError):
        verify_backup(path, env.key.identity_file)


async def test_foreign_key_violations_in_a_backup_do_not_verify(
    env: BackupEnv, tmp_path: Path
) -> None:
    snapshot = maintenance.vacuum_into(env.db_path, tmp_path / "snap.db")
    with closing(sqlite3.connect(snapshot, isolation_level=None)) as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            "INSERT INTO users (username, display_name, status, secret, plan_id, expires_at,"
            " created_at, updated_at) VALUES ('orphan', 'Orphan', 'active', ?, 99999, 1, 1, 1)",
            (SECRETS[0],),
        )
    path = _craft(tmp_path / "fk.sqlite.zst.age", env.key, snapshot.read_bytes())
    with pytest.raises(BackupIntegrityError, match="foreign_key_check"):
        verify_backup(path, env.key.identity_file)


# --- identity files -----------------------------------------------------------------------------


def test_parse_identities_skips_comments_and_blank_lines() -> None:
    first, second = make_key_pair(), make_key_pair()
    text = f"# created: today\n\n{first}\n   \n# other\n  {second}  \n"
    parsed = backup_domain.parse_identities(text)
    assert [str(i.to_public()) for i in parsed] == [
        str(pyrage_identity(first).to_public()),
        str(pyrage_identity(second).to_public()),
    ]


def make_key_pair() -> str:
    from pyrage import x25519

    return str(x25519.Identity.generate())


def pyrage_identity(text: str) -> Any:
    from pyrage import x25519

    return x25519.Identity.from_str(text)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "no age secret key"),
        ("# only a comment\n", "no age secret key"),
        ("age1" + "q" * 58 + "\n", "not an age secret key"),  # a public key is not an identity
        ("hunter2\n", "not an age secret key"),
        ("AGE-SECRET-KEY-1QQQQ\n", "invalid age secret key"),
    ],
)
def test_parse_identities_refuses_junk_without_echoing_it(text: str, message: str) -> None:
    with pytest.raises(BackupError, match=message) as excinfo:
        backup_domain.parse_identities(text)
    for line in text.splitlines():
        if line and not line.startswith("#"):
            assert line not in str(excinfo.value)


def test_load_identities_reports_unreadable_files(tmp_path: Path) -> None:
    with pytest.raises(BackupError, match="cannot read identity file"):
        backup_domain.load_identities(tmp_path / "missing.txt")
    binary = tmp_path / "binary.bin"
    binary.write_bytes(b"\xff\xfe\x00\x80")
    with pytest.raises(BackupError, match="cannot read identity file"):
        backup_domain.load_identities(binary)
    with pytest.raises(BackupError, match="no age identity"):
        backup_domain.load_identities([])


# --- row counts helper --------------------------------------------------------------------------


def test_row_counts_lists_every_table_but_not_sqlite_internals(tmp_path: Path) -> None:
    db = tmp_path / "x.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE a (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)")
        conn.execute('CREATE TABLE "odd""name" (v TEXT)')
        conn.execute("CREATE TABLE empty_one (v TEXT)")
        conn.execute("INSERT INTO a (v) VALUES ('x'), ('y')")
        conn.execute('INSERT INTO "odd""name" VALUES (1)')
        conn.commit()
    assert backup_domain.row_counts(db) == {"a": 2, 'odd"name': 1, "empty_one": 0}


# --- restore: the round trip --------------------------------------------------------------------


async def test_restore_round_trip_preserves_every_table(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], target: Path
) -> None:
    await seed_database(sessionmaker)
    before = table_checksums(env.db_path)
    audit_before = table_rows(env.db_path, "audit_log")
    settings_before = table_rows(env.db_path, "settings")
    result = await create_backup(
        env.settings, kind="hourly", clock=env.clock, sessionmaker=sessionmaker
    )
    live_after_backup = table_checksums(env.db_path)

    restored = await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)

    assert restored.target == target
    assert restored.moved_aside == ()
    assert restored.schema_revision == migrate.head_revision()
    assert dict(restored.row_counts) == dict(result.row_counts)
    after = table_checksums(target)
    assert set(after) == set(before)
    # every table that the restore itself does not touch is identical, rows and content
    untouched = set(before) - {"backups", "audit_log", "settings"}
    assert "users" in untouched
    assert "plans" in untouched
    for table in sorted(untouched):
        assert after[table] == before[table], f"table {table} differs after the round trip"
    # the three tables the restore writes to: the old content is intact, plus the restore's rows
    audit_after = table_rows(target, "audit_log")
    assert audit_after[: len(audit_before)] == audit_before
    assert {r[5] for r in audit_after[len(audit_before) :]} >= {
        "restore.safe_mode.enter",
        "backup.restore",
    }
    settings_after = table_rows(target, "settings")
    assert [r for r in settings_after if r[0] != restore_domain.SAFE_MODE_KEY] == settings_before
    [backup_row] = backup_rows(target)
    assert backup_row["status"] == "failed"  # the snapshot caught its own backup "running"
    assert "in progress" in backup_row["error"]
    # the restore did not touch the live database
    assert table_checksums(env.db_path) == live_after_backup
    # and user secrets came through byte for byte
    assert table_rows(target, "users") == table_rows(env.db_path, "users")
    assert set(SECRETS) <= set(column_values(target, "users", "secret"))


async def test_restored_database_is_a_healthy_single_file_with_the_right_mode(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], target: Path
) -> None:
    result = await _backup_of_seeded_db(env, sessionmaker)
    await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)

    assert mode_of(target) == 0o640
    assert mode_of(target.parent) == 0o750  # created on demand
    assert listing(target.parent) == ["mtpanel.db"]  # no -wal/-shm, no staging file
    assert maintenance.integrity_check(target) == []
    assert maintenance.foreign_key_check(target) == []
    assert _pragma(target, "auto_vacuum") == 2  # INCREMENTAL survives VACUUM INTO + restore
    assert _pragma(target, "journal_mode") == "delete"  # one file; the panel switches to WAL
    assert migrate.current_revision(target) == migrate.head_revision()


async def test_restored_database_opens_with_the_application_engine(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], target: Path
) -> None:
    result = await _backup_of_seeded_db(env, sessionmaker)
    await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)

    engine = make_engine(target)
    try:
        sm = make_sessionmaker(engine)
        async with read_session(sm) as session:
            names = sorted((await session.execute(select(User.username))).scalars())
            assert names == ["user0", "user1", "user2"]
            assert await restore_domain.is_safe_mode(session) is True
        async with write_tx(sm) as session:  # writable, not read-only
            await restore_domain.leave_safe_mode(
                session, actor="cli", confirm_phrase="I UNDERSTAND", now=NOW
            )
        async with read_session(sm) as session:
            assert await restore_domain.is_safe_mode(session) is False
    finally:
        await engine.dispose()


async def test_restore_puts_the_database_into_safe_mode(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], target: Path
) -> None:
    result = await _backup_of_seeded_db(env, sessionmaker)
    env.clock.advance(7200)
    restored = await restore_backup(
        result.path, env.key.identity_file, target, clock=env.clock, actor="cli"
    )

    info = restored.safe_mode
    assert info.entered_at == NOW + 7200
    assert info.source == f"backup:{result.path.name}"
    assert info.backup_taken_at == NOW  # the time in the file name
    assert restored.backup_taken_at == NOW
    stored = json.loads(setting_value(target, restore_domain.SAFE_MODE_KEY) or "")
    assert stored == {
        "entered_at": NOW + 7200,
        "source": f"backup:{result.path.name}",
        "backup_taken_at": NOW,
    }
    [enter] = audit_rows(target, "restore.safe_mode.enter")
    assert enter["at"] == NOW + 7200
    [done] = audit_rows(target, "backup.restore")
    assert done["actor"] == "cli"
    assert result.path.name in done["diff_json"]
    # safe mode is a property of the *restored* database only
    assert setting_value(env.db_path, restore_domain.SAFE_MODE_KEY) is None
    assert audit_rows(env.db_path, "backup.restore") == []


async def test_restoring_a_backup_taken_in_safe_mode_stays_in_safe_mode(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], target: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        await restore_domain.enter_safe_mode(
            session, actor="cli", source="backup:older", backup_taken_at=1, now=10
        )
    result = await create_backup(
        env.settings, kind="hourly", clock=env.clock, sessionmaker=sessionmaker
    )
    restored = await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)
    assert restored.safe_mode.source == f"backup:{result.path.name}"  # refreshed by the new restore
    assert restored.safe_mode.entered_at == NOW
    carried, refreshed = audit_rows(target, "restore.safe_mode.enter")  # old one + the new one
    assert json.loads(carried["diff_json"])["was_already_set"] is False
    assert json.loads(refreshed["diff_json"])["was_already_set"] is True


async def test_restore_marks_backups_caught_mid_flight_as_failed(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], target: Path
) -> None:
    result = await create_backup(
        env.settings, kind="hourly", clock=env.clock, sessionmaker=sessionmaker
    )
    await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)
    [row] = backup_rows(target)
    assert row["status"] == "failed"
    assert row["finished_at"] == NOW
    # while the live database still says the backup went fine
    assert backup_rows(env.db_path)[0]["status"] == "ok"


async def test_restore_accepts_parsed_identities_and_any_recipient_key(
    tmp_path: Path, migrated_db_path: Path
) -> None:
    env = make_env(tmp_path, migrated_db_path, recipients=2)
    result = await create_backup(env.settings, kind="daily", clock=env.clock)
    for index, key in enumerate(env.keys):
        out = tmp_path / f"out{index}" / "mtpanel.db"
        identities = backup_domain.load_identities(key.identity_file)
        restored = await restore_backup(result.path, identities, out, clock=env.clock)
        assert dict(restored.row_counts) == dict(result.row_counts)


async def test_restore_of_an_unencrypted_pre_upgrade_snapshot_needs_no_identity(
    env: BackupEnv, target: Path
) -> None:
    settings = env.with_backup(age_recipients=[])
    result = await create_backup(settings, kind="pre_upgrade", clock=env.clock)
    assert result.encrypted is False
    restored = await restore_backup(result.path, None, target, clock=env.clock)
    assert restored.safe_mode.source == f"backup:{result.path.name}"
    assert restored.backup_taken_at == NOW
    assert mode_of(target) == 0o640  # the private 0600 snapshot becomes a normal DB file


async def test_restore_of_a_renamed_file_falls_back_to_the_snapshots_running_row(
    env: BackupEnv, tmp_path: Path, target: Path
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    renamed = tmp_path / "copy-of-backup.bin"
    renamed.write_bytes(result.path.read_bytes())
    restored = await restore_backup(renamed, env.key.identity_file, target, clock=env.clock)
    assert restored.backup_taken_at == NOW  # started_at of the backup that was running then
    assert restored.safe_mode.source == "backup:copy-of-backup.bin"


async def test_restore_of_a_hand_made_backup_has_an_unknown_backup_time(
    env: BackupEnv, tmp_path: Path, target: Path
) -> None:
    snapshot = maintenance.vacuum_into(env.db_path, tmp_path / "manual.db")
    path = _craft(tmp_path / "manual.bin", env.key, snapshot.read_bytes())
    restored = await restore_backup(path, env.key.identity_file, target, clock=env.clock)
    assert restored.backup_taken_at is None
    assert restored.safe_mode.backup_taken_at is None


async def test_restore_creates_missing_parent_directories(env: BackupEnv, tmp_path: Path) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    deep = tmp_path / "a" / "b" / "mtpanel.db"
    await restore_backup(result.path, env.key.identity_file, deep, clock=env.clock)
    assert deep.is_file()


async def test_restoring_the_same_backup_twice_gives_equal_databases(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], tmp_path: Path
) -> None:
    result = await _backup_of_seeded_db(env, sessionmaker)
    first, second = tmp_path / "one" / "db", tmp_path / "two" / "db"
    await restore_backup(result.path, env.key.identity_file, first, clock=env.clock)
    await restore_backup(result.path, env.key.identity_file, second, clock=env.clock)
    assert table_checksums(first) == table_checksums(second)


# --- restore: it never overwrites ---------------------------------------------------------------


@pytest.mark.parametrize(
    "existing", ["db", "wal", "shm", "journal", "dangling-symlink", "directory"]
)
async def test_restore_refuses_to_touch_an_existing_target(
    env: BackupEnv, target: Path, existing: str
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    make_dir(target.parent)
    if existing == "db":
        put(target, b"precious live database")
    elif existing == "wal":
        put(target.with_name(target.name + "-wal"), b"stale wal")
    elif existing == "shm":
        put(target.with_name(target.name + "-shm"), b"stale shm")
    elif existing == "journal":
        put(target.with_name(target.name + "-journal"), b"hot journal")
    elif existing == "dangling-symlink":
        link_to(target, target.parent / "nowhere")
    else:
        make_dir(target)
    before = dir_contents(target.parent)

    with pytest.raises(TargetExistsError, match="already exists"):
        await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)

    # nothing created, nothing changed, no staging file left
    assert dir_contents(target.parent) == before
    assert setting_value(env.db_path, restore_domain.SAFE_MODE_KEY) is None


async def test_restore_never_writes_into_the_live_database_by_accident(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    result = await create_backup(
        env.settings, kind="hourly", clock=env.clock, sessionmaker=sessionmaker
    )
    live = table_checksums(env.db_path)
    with pytest.raises(TargetExistsError):
        await restore_backup(result.path, env.key.identity_file, env.db_path, clock=env.clock)
    assert table_checksums(env.db_path) == live


# --- restore: replace ---------------------------------------------------------------------------


async def test_replace_moves_the_old_database_and_its_sidecars_aside(
    env: BackupEnv, tmp_path: Path, target: Path
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    target.parent.mkdir(parents=True)
    old = {
        "": b"old main file",
        "-wal": b"old wal",
        "-shm": b"old shm",
        "-journal": b"old journal",
    }
    for suffix, content in old.items():
        target.with_name(target.name + suffix).write_bytes(content)

    restored = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )

    stamp = "20261007T060000Z"
    expected = {
        target.with_name(f"{target.name}.pre-restore-{stamp}{suffix}"): content
        for suffix, content in old.items()
    }
    assert set(restored.moved_aside) == set(expected)
    for path, content in expected.items():
        assert path.read_bytes() == content  # moved, never deleted or altered
    assert maintenance.integrity_check(target) == []  # the new database is in place
    assert restore_domain.SAFE_MODE_KEY in {r[0] for r in table_rows(target, "settings")}
    assert sorted(listing(target.parent)) == sorted(["mtpanel.db", *(p.name for p in expected)])


async def test_replace_of_a_real_live_database_keeps_it_restorable(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], tmp_path: Path
) -> None:
    """The scenario of a restore over a damaged live database: the old file stays usable."""
    await seed_database(sessionmaker)
    result = await create_backup(
        env.settings, kind="hourly", clock=env.clock, sessionmaker=sessionmaker
    )
    live_checksums = table_checksums(env.db_path)
    live_copy = tmp_path / "copy-of-live.db"
    live_copy.write_bytes(env.db_path.read_bytes())  # no writers are active in this test
    await sessionmaker.kw["bind"].dispose()  # close pooled connections: the WAL is folded in

    restored = await restore_backup(
        result.path, env.key.identity_file, env.db_path, replace=True, clock=env.clock
    )
    [aside] = restored.moved_aside
    assert aside.name == "mtpanel.db.pre-restore-20261007T060000Z"
    assert table_checksums(aside) == live_checksums
    assert table_checksums(env.db_path)["users"] == live_checksums["users"]


async def test_replace_twice_in_the_same_second_does_not_clobber_the_first_aside(
    env: BackupEnv, target: Path
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    target.parent.mkdir(parents=True)
    put(target, b"generation 0")
    first = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )
    second = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )
    [aside1] = first.moved_aside
    [aside2] = second.moved_aside
    assert aside1 != aside2
    assert aside1.read_bytes() == b"generation 0"
    assert aside2.name.endswith("-1")
    assert maintenance.integrity_check(aside2) == []  # the first restored database


async def test_replace_without_an_existing_target_just_restores(
    env: BackupEnv, target: Path
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    restored = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )
    assert restored.moved_aside == ()
    assert listing(target.parent) == ["mtpanel.db"]


async def test_replace_of_a_leftover_wal_without_a_database_moves_it_aside(
    env: BackupEnv, target: Path
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    target.parent.mkdir(parents=True)
    wal = target.with_name(target.name + "-wal")
    wal.write_bytes(b"orphaned wal that would be replayed into the new file")
    restored = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )
    assert not wal.exists()
    [aside] = restored.moved_aside
    assert aside.name == "mtpanel.db.pre-restore-20261007T060000Z-wal"
    assert maintenance.integrity_check(target) == []


async def test_replace_refuses_a_directory_as_target(env: BackupEnv, target: Path) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    make_dir(target)
    with pytest.raises(TargetExistsError, match="not a regular file"):
        await restore_backup(
            result.path, env.key.identity_file, target, replace=True, clock=env.clock
        )
    assert is_dir(target)


# --- restore: failures leave the old state and no temporary files -------------------------------


@pytest.mark.parametrize("replace", [False, True])
async def test_wrong_identity_changes_nothing(
    env: BackupEnv, tmp_path: Path, target: Path, replace: bool
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    target.parent.mkdir(parents=True)
    if replace:
        put(target, b"old database")
    wrong = make_key(tmp_path / "wrong", "wrong.txt")
    names_before = listing(target.parent)

    with pytest.raises(DecryptionError):
        await restore_backup(
            result.path, wrong.identity_file, target, replace=replace, clock=env.clock
        )

    assert listing(target.parent) == names_before  # no staging file, nothing moved aside
    if replace:
        assert file_bytes(target) == b"old database"


async def test_corrupt_backup_changes_nothing(env: BackupEnv, tmp_path: Path, target: Path) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    data = bytearray(result.path.read_bytes())
    data[len(data) // 2] ^= 0x10
    broken = tmp_path / "broken.sqlite.zst.age"
    broken.write_bytes(bytes(data))
    target.parent.mkdir(parents=True)
    put(target, b"old database")
    with pytest.raises(DecryptionError):
        await restore_backup(broken, env.key.identity_file, target, replace=True, clock=env.clock)
    assert listing(target.parent) == ["mtpanel.db"]
    assert file_bytes(target) == b"old database"


async def test_integrity_failure_of_the_decrypted_database_changes_nothing(
    env: BackupEnv, target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    target.parent.mkdir(parents=True)
    put(target, b"old database")
    monkeypatch.setattr(maintenance, "integrity_check", lambda _p: ["Page 2: never used"])
    with pytest.raises(BackupIntegrityError, match="integrity_check"):
        await restore_backup(
            result.path, env.key.identity_file, target, replace=True, clock=env.clock
        )
    assert listing(target.parent) == ["mtpanel.db"]
    assert file_bytes(target) == b"old database"


async def test_a_failure_while_entering_safe_mode_publishes_nothing(
    env: BackupEnv, target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A restored database must never appear at the target without the safe-mode flag."""
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)

    async def broken(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("settings table is on fire")

    monkeypatch.setattr(restore_domain, "enter_safe_mode", broken)
    with pytest.raises(RuntimeError, match="on fire"):
        await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)
    assert listing(target.parent) == []
    assert not exists(target)


async def test_a_failure_to_publish_puts_the_old_database_back(
    env: BackupEnv, target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    target.parent.mkdir(parents=True)
    old = {"": b"old main", "-wal": b"old wal", "-shm": b"old shm"}
    for suffix, content in old.items():
        target.with_name(target.name + suffix).write_bytes(content)

    def no_link(_src: Any, _dst: Any) -> None:
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "link", no_link)
    with pytest.raises(PermissionError):
        await restore_backup(
            result.path, env.key.identity_file, target, replace=True, clock=env.clock
        )
    monkeypatch.undo()

    for suffix, content in old.items():
        assert target.with_name(target.name + suffix).read_bytes() == content
    assert sorted(listing(target.parent)) == sorted(target.name + s for s in old)


async def test_a_target_that_appears_during_the_restore_is_not_overwritten(
    env: BackupEnv, target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    real = backup_domain._finalize_single_file

    def finalize_then_race(staged: Path) -> None:
        real(staged)
        put(target, b"somebody else's database")

    monkeypatch.setattr(backup_domain, "_finalize_single_file", finalize_then_race)
    with pytest.raises(TargetExistsError, match="appeared"):
        await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)
    assert file_bytes(target) == b"somebody else's database"
    assert listing(target.parent) == ["mtpanel.db"]


async def test_cancelling_a_restore_leaves_no_staging_file(
    env: BackupEnv, target: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    result = await create_backup(env.settings, kind="hourly", clock=env.clock)

    async def cancelled(*_args: Any, **_kwargs: Any) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(restore_domain, "enter_safe_mode", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)
    assert listing(target.parent) == []


async def test_restore_without_the_panel_schema_fails_without_leftovers(
    env: BackupEnv, tmp_path: Path, target: Path
) -> None:
    """A valid age+zstd+SQLite file that is not a panel database cannot enter safe mode."""
    path = _craft(tmp_path / "foreign.sqlite.zst.age", env.key, _sqlite_bytes(tmp_path))
    with pytest.raises(Exception, match=r"settings|no such table"):
        await restore_backup(path, env.key.identity_file, target, clock=env.clock)
    assert listing(target.parent) == []


async def test_restore_leaves_the_backup_file_alone(env: BackupEnv, target: Path) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    before = result.path.read_bytes()
    await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)
    assert result.path.read_bytes() == before
    assert mode_of(result.path) == 0o640


async def test_restore_runs_with_a_frozen_or_system_clock(env: BackupEnv, target: Path) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    restored = await restore_backup(result.path, env.key.identity_file, target)  # SystemClock
    assert restored.safe_mode.entered_at >= NOW  # wall clock, after the fake START
    # the clock argument really is used when given
    other = target.with_name("other.db")
    again = await restore_backup(
        result.path, env.key.identity_file, other, clock=FakeClock(NOW + 5)
    )
    assert again.safe_mode.entered_at == NOW + 5


async def test_backups_row_of_the_source_database_is_not_changed_by_verify_or_restore(
    env: BackupEnv, target: Path
) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    rows = backup_rows(env.db_path)
    verify_backup(result.path, env.key.identity_file)
    await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)
    assert backup_rows(env.db_path) == rows
    # sanity: the ORM view of the restored database sees the failed row too
    engine = make_engine(target)
    try:
        async with read_session(make_sessionmaker(engine)) as session:
            statuses = list((await session.execute(select(Backup.status))).scalars())
    finally:
        await engine.dispose()
    assert statuses == ["failed"]
