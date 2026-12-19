"""``create_backup``: file name, modes, atomicity, the row, failure paths, concurrency."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import sqlite3
import threading
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pyrage
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker

from mtpanel.db import maintenance
from mtpanel.db.engine import write_tx
from mtpanel.db.models import Backup
from mtpanel.domain import audit
from mtpanel.domain import backup as backup_domain
from mtpanel.domain.backup import (
    AGE_MAGIC,
    BackupError,
    BackupIntegrityError,
    InvalidRecipientError,
    NoRecipientsError,
    create_backup,
    parse_backup_filename,
    verify_backup,
)
from mtpanel.timeutil import FakeClock
from tests.unit.test_backup_support import (
    SECRETS,
    START,
    START_NAME_STAMP,
    BackupEnv,
    audit_rows,
    backup_rows,
    leftover_workdirs,
    listing,
    make_env,
    make_key,
    mode_of,
    seed_database,
    table_checksums,
)


@pytest.fixture
def env(tmp_path: Path, migrated_db_path: Path) -> BackupEnv:
    return make_env(tmp_path, migrated_db_path)


# --- the happy path -----------------------------------------------------------------------------


async def test_create_writes_an_encrypted_backup_and_records_it(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    await seed_database(sessionmaker)
    before = table_checksums(env.db_path)

    result = await create_backup(
        env.settings, kind="hourly", clock=env.clock, sessionmaker=sessionmaker
    )

    expected_name = f"hourly-{START_NAME_STAMP}.sqlite.zst.age"
    assert result.path == env.backups_dir / expected_name
    assert result.kind == "hourly"
    assert result.encrypted is True
    assert parse_backup_filename(result.path.name) == ("hourly", int(START.timestamp()), True)
    # exactly the final file: no .part, no work directory, nothing else
    assert listing(env.backups_dir) == [expected_name]
    assert leftover_workdirs(env.tmp_path) == []
    assert mode_of(result.path) == 0o640
    assert mode_of(env.backups_dir) == 0o750  # created by the backup (tmpfiles does it in prod)
    data = result.path.read_bytes()
    assert data.startswith(AGE_MAGIC)
    assert len(data) == result.size_bytes
    assert hashlib.sha256(data).hexdigest() == result.sha256
    # the ciphertext leaks neither the SQLite header nor a user secret
    assert b"SQLite format 3" not in data
    assert all(secret.encode() not in data for secret in SECRETS)

    [row] = backup_rows(env.db_path)
    assert row["status"] == "ok"
    assert row["kind"] == "hourly"
    assert row["started_at"] == int(START.timestamp())
    assert row["finished_at"] == int(START.timestamp())
    assert row["local_path"] == str(result.path)
    assert row["size_bytes"] == result.size_bytes
    assert row["sha256"] == result.sha256
    assert row["integrity_ok"] == 1
    assert row["error"] is None
    assert row["uploaded_at"] is None
    assert row["id"] == result.backup_id
    counts = json.loads(row["row_counts_json"])
    assert counts == dict(result.row_counts)
    # the snapshot was taken after the "running" row was committed and before anything else
    assert counts["backups"] == before["backups"][0] + 1
    for table, (n, _digest) in before.items():
        if table != "backups":
            assert counts[table] == n

    [audit_row] = audit_rows(env.db_path, "backup.create")
    assert audit_row["actor"] == "cli"
    assert audit_row["entity_type"] == "backup"
    assert audit_row["entity_id"] == result.backup_id
    assert result.sha256 not in (audit_row["diff_json"] or "")  # a full digest would be masked


async def test_every_recipient_can_decrypt(tmp_path: Path, migrated_db_path: Path) -> None:
    env = make_env(tmp_path, migrated_db_path, recipients=3)
    result = await create_backup(env.settings, kind="daily", clock=env.clock)
    assert result.path.name == f"daily-{START_NAME_STAMP}.sqlite.zst.age"
    for key in env.keys:
        verified = verify_backup(result.path, key.identity_file)
        assert verified.row_counts == dict(result.row_counts)
    outsider = make_key(tmp_path / "other", "outsider.txt")
    with pytest.raises(backup_domain.DecryptionError):
        verify_backup(result.path, outsider.identity_file)


async def test_duplicate_recipients_are_encrypted_once(
    tmp_path: Path, migrated_db_path: Path
) -> None:
    env = make_env(tmp_path, migrated_db_path)
    settings = env.with_backup(age_recipients=[env.key.public, env.key.public])
    result = await create_backup(settings, kind="hourly", clock=env.clock)
    assert verify_backup(result.path, env.key.identity_file).row_counts


async def test_existing_backups_directory_is_left_alone(env: BackupEnv) -> None:
    env.backups_dir.mkdir()
    env.backups_dir.chmod(0o2750)
    mode_before = mode_of(env.backups_dir)
    await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert mode_of(env.backups_dir) == mode_before


async def test_default_engine_is_opened_and_disposed(env: BackupEnv) -> None:
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert result.path.is_file()
    assert backup_rows(env.db_path)[0]["status"] == "ok"


async def test_snapshot_is_taken_with_vacuum_into_in_a_private_directory(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[Path, Path, int, int]] = []
    real = maintenance.vacuum_into

    def spy(db_path: Any, dest: Any) -> Path:
        dest = Path(dest)
        seen.append((Path(db_path), dest, mode_of(dest.parent), 0))
        out = real(db_path, dest)
        seen[-1] = (*seen[-1][:3], mode_of(out))
        return out

    monkeypatch.setattr(maintenance, "vacuum_into", spy)
    await create_backup(env.settings, kind="hourly", clock=env.clock)
    [(db_path, dest, dir_mode, file_mode)] = seen
    assert db_path == env.db_path  # the live file is the source, but only through VACUUM INTO
    assert dest.parent.parent == env.state_dir
    assert dest.parent.name.startswith(".backup-")
    assert dir_mode == 0o700
    assert file_mode == 0o600
    assert not dest.parent.exists()  # removed afterwards


async def test_the_final_name_appears_only_when_the_file_is_complete(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """While the ciphertext is written only a hidden ``.part`` file exists, never a ``*.age``."""
    seen: list[tuple[list[str], int]] = []
    real = pyrage.encrypt_io

    def spy(reader: Any, writer: Any, recipients: Any) -> None:
        part = env.backups_dir / f".hourly-{START_NAME_STAMP}.sqlite.zst.age.part"
        seen.append((listing(env.backups_dir), mode_of(part)))
        real(reader, writer, recipients)
        seen.append((listing(env.backups_dir), mode_of(part)))

    monkeypatch.setattr(pyrage, "encrypt_io", spy)
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)

    hidden = [f".hourly-{START_NAME_STAMP}.sqlite.zst.age.part"]
    assert seen == [(hidden, 0o640), (hidden, 0o640)]  # the uploader's *.age glob sees nothing
    assert listing(env.backups_dir) == [result.path.name]


async def test_the_file_is_flushed_to_disk_before_it_is_published(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Order of events: fsync(file), link to the final name, fsync(directory)."""
    events: list[tuple[str, str]] = []
    real_fsync = os.fsync
    real_link = os.link

    def fsync(fd: int) -> None:
        events.append(("fsync", os.readlink(f"/proc/self/fd/{fd}")))
        real_fsync(fd)

    def link(src: Any, dst: Any, **kwargs: Any) -> None:
        events.append(("link", os.fspath(dst)))
        real_link(src, dst, **kwargs)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "link", link)
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)

    part = str(env.backups_dir / f".{result.path.name}.part")
    names = [
        (kind, target)
        for kind, target in events
        if kind == "link" or target.startswith(str(env.backups_dir))
    ]
    assert names == [
        ("fsync", part),
        ("link", str(result.path)),
        ("fsync", str(env.backups_dir)),
    ]


# --- pre_upgrade without recipients ---------------------------------------------------------------


async def test_pre_upgrade_without_recipients_stays_local_unencrypted_and_private(
    env: BackupEnv,
) -> None:
    settings = env.with_backup(age_recipients=[])
    result = await create_backup(settings, kind="pre_upgrade", clock=env.clock)

    assert result.encrypted is False
    assert result.path == env.snapshots_dir / f"pre_upgrade-{START_NAME_STAMP}.sqlite.zst"
    assert mode_of(result.path) == 0o600
    assert mode_of(env.snapshots_dir) == 0o700
    assert not env.backups_dir.exists()  # never in the directory the uploader reads
    assert listing(env.snapshots_dir) == [result.path.name]
    assert leftover_workdirs(env.tmp_path) == []
    # no identity needed to verify an unencrypted snapshot; its content is a healthy database
    assert verify_backup(result.path).row_counts == dict(result.row_counts)
    [row] = backup_rows(env.db_path)
    assert row["status"] == "ok"
    assert row["local_path"] == str(result.path)


async def test_pre_upgrade_with_recipients_is_encrypted_in_the_backups_directory(
    env: BackupEnv,
) -> None:
    result = await create_backup(env.settings, kind="pre_upgrade", clock=env.clock)
    assert result.encrypted is True
    assert result.path.parent == env.backups_dir
    assert result.path.name == f"pre_upgrade-{START_NAME_STAMP}.sqlite.zst.age"
    assert not env.snapshots_dir.exists()


async def test_private_snapshots_directory_with_loose_mode_is_refused(env: BackupEnv) -> None:
    env.snapshots_dir.mkdir()
    env.snapshots_dir.chmod(0o755)
    settings = env.with_backup(age_recipients=[])
    with pytest.raises(BackupError, match="private directory"):
        await create_backup(settings, kind="pre_upgrade", clock=env.clock)
    assert listing(env.snapshots_dir) == []
    assert backup_rows(env.db_path)[0]["status"] == "failed"
    assert leftover_workdirs(env.tmp_path) == []


# --- refusals -----------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["hourly", "daily"])
async def test_no_recipients_is_refused_and_recorded_as_failed(env: BackupEnv, kind: str) -> None:
    settings = env.with_backup(age_recipients=[])
    with pytest.raises(NoRecipientsError, match="age_recipients") as excinfo:
        await create_backup(settings, kind=kind, clock=env.clock)

    assert not env.backups_dir.exists()
    assert not env.snapshots_dir.exists()
    assert leftover_workdirs(env.tmp_path) == []
    [row] = backup_rows(env.db_path)
    assert row["status"] == "failed"
    assert row["kind"] == kind
    assert "age_recipients" in row["error"]
    assert row["local_path"] is None
    assert excinfo.value.backup_id == row["id"]
    [failed] = audit_rows(env.db_path, "backup.failed")
    assert failed["entity_id"] == row["id"]


@pytest.mark.parametrize(
    "bad",
    [
        "age1junk",
        "",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x",
        "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
        "age1" + "q" * 58,  # right shape, invalid bech32 checksum
    ],
)
@pytest.mark.parametrize("kind", ["hourly", "pre_upgrade"])
async def test_invalid_recipient_is_refused_never_downgraded_to_plaintext(
    env: BackupEnv, bad: str, kind: str
) -> None:
    settings = env.with_backup(age_recipients=[env.key.public, bad])
    with pytest.raises(InvalidRecipientError) as excinfo:
        await create_backup(settings, kind=kind, clock=env.clock)
    assert "age_recipients[2]" in str(excinfo.value)
    if bad:
        assert bad not in str(excinfo.value)  # the value is never echoed
    assert listing(env.backups_dir) == []
    assert not env.snapshots_dir.exists()
    assert backup_rows(env.db_path)[0]["status"] == "failed"
    assert leftover_workdirs(env.tmp_path) == []


@pytest.mark.parametrize("kind", ["hostconf", "weekly", ""])
async def test_hostconf_and_unknown_kinds_are_rejected_before_anything_happens(
    env: BackupEnv, kind: str
) -> None:
    with pytest.raises(ValueError, match=r"hostconf|unknown backup kind"):
        await create_backup(env.settings, kind=kind, clock=env.clock)
    assert backup_rows(env.db_path) == []
    assert not env.backups_dir.exists()


async def test_missing_database_raises_before_recording_anything(tmp_path: Path) -> None:
    env_missing = make_env(tmp_path, tmp_path / "mtpanel.db")  # the file is never created
    with pytest.raises(FileNotFoundError, match="database not found"):
        await create_backup(env_missing.settings, kind="hourly", clock=FakeClock(START))
    assert not env_missing.backups_dir.exists()
    assert leftover_workdirs(tmp_path) == []
    assert not (tmp_path / "mtpanel.db").exists()  # not created as a side effect


async def test_an_existing_backup_is_never_overwritten(env: BackupEnv) -> None:
    first = await create_backup(env.settings, kind="hourly", clock=env.clock)
    first_bytes = first.path.read_bytes()
    with pytest.raises(BackupError, match="already exists"):
        await create_backup(env.settings, kind="hourly", clock=env.clock)  # same second
    assert first.path.read_bytes() == first_bytes
    assert listing(env.backups_dir) == [first.path.name]
    assert leftover_workdirs(env.tmp_path) == []
    rows = backup_rows(env.db_path)
    assert [r["status"] for r in rows] == ["ok", "failed"]
    assert rows[1]["local_path"] is None  # the failed row must not point at the first file


async def test_a_racing_creator_of_the_same_name_loses_at_publish_time(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The name is free at the start but taken by the time of the atomic publish."""
    final = env.backups_dir / f"hourly-{START_NAME_STAMP}.sqlite.zst.age"
    real = backup_domain._write_artifact

    def write_then_race(snapshot: Path, part: Path, job: Any) -> tuple[str, int]:
        out = real(snapshot, part, job)
        final.write_bytes(b"someone else was faster")
        return out

    monkeypatch.setattr(backup_domain, "_write_artifact", write_then_race)
    with pytest.raises(BackupError, match="already exists"):
        await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert final.read_bytes() == b"someone else was faster"
    assert listing(env.backups_dir) == [final.name]  # the .part file is gone
    assert leftover_workdirs(env.tmp_path) == []


# --- failure paths leave no artifacts -----------------------------------------------------------


async def test_integrity_check_failure_records_failed_and_leaves_no_artifacts(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        maintenance,
        "integrity_check",
        lambda _path: ["*** in database main ***", "Page 4: never used"],
    )
    with pytest.raises(BackupIntegrityError, match="integrity_check") as excinfo:
        await create_backup(env.settings, kind="hourly", clock=env.clock)

    assert listing(env.backups_dir) == []
    assert leftover_workdirs(env.tmp_path) == []
    [row] = backup_rows(env.db_path)
    assert row["status"] == "failed"
    assert row["integrity_ok"] == 0
    assert row["local_path"] is None
    assert row["sha256"] is None
    assert row["size_bytes"] is None
    assert "integrity_check" in row["error"]
    assert "Page 4" in row["error"]
    assert row["finished_at"] == int(START.timestamp())
    assert excinfo.value.backup_id == row["id"]
    [failed] = audit_rows(env.db_path, "backup.failed")
    assert "Page 4" in failed["diff_json"]


async def test_a_really_corrupted_snapshot_fails_the_backup(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    await seed_database(sessionmaker)
    real = maintenance.vacuum_into

    def corrupting(db_path: Any, dest: Any) -> Path:
        out = real(db_path, dest)
        with out.open("r+b") as fh:  # trash two pages in the middle of the file
            fh.seek(4096 * 5)
            fh.write(b"\xff" * 8192)
        return out

    monkeypatch.setattr(maintenance, "vacuum_into", corrupting)
    with pytest.raises(BackupError):
        await create_backup(env.settings, kind="hourly", clock=env.clock, sessionmaker=sessionmaker)
    assert listing(env.backups_dir) == []
    assert leftover_workdirs(env.tmp_path) == []
    assert backup_rows(env.db_path)[0]["status"] == "failed"


async def test_foreign_key_violations_fail_the_backup(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(maintenance, "foreign_key_check", lambda _path: [("users", 1, "plans", 0)])
    with pytest.raises(BackupIntegrityError, match="foreign_key_check"):
        await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert listing(env.backups_dir) == []
    assert leftover_workdirs(env.tmp_path) == []
    assert backup_rows(env.db_path)[0]["status"] == "failed"


async def test_snapshot_failure_leaves_no_artifacts(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def disk_full(_db: Any, dest: Any) -> Path:
        Path(dest).write_bytes(b"half a snapshot")
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(maintenance, "vacuum_into", disk_full)
    with pytest.raises(BackupError, match="No space left"):
        await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert leftover_workdirs(env.tmp_path) == []  # the half-written plaintext is gone too
    assert listing(env.backups_dir) == []
    assert "No space left" in backup_rows(env.db_path)[0]["error"]


async def test_encryption_failure_removes_the_part_file_and_the_snapshot(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_encrypt(reader: Any, writer: Any, _recipients: Any) -> None:
        writer.write(reader.read(100))
        raise OSError(5, "I/O error")

    monkeypatch.setattr(pyrage, "encrypt_io", broken_encrypt)
    with pytest.raises(BackupError, match="I/O error"):
        await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert listing(env.backups_dir) == []  # no final file and no hidden .part
    assert leftover_workdirs(env.tmp_path) == []
    assert backup_rows(env.db_path)[0]["status"] == "failed"


async def test_failure_to_publish_removes_everything(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_link(_src: Any, _dst: Any) -> None:
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "link", no_link)
    with pytest.raises(BackupError, match="not permitted"):
        await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert listing(env.backups_dir) == []
    assert leftover_workdirs(env.tmp_path) == []


async def test_error_text_is_redacted_and_truncated(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    leak = "ee" + SECRETS[0]

    def leaky(_db: Any, _dest: Any) -> Path:
        raise RuntimeError(f"link tg://proxy?secret={leak} failed " + "x" * 2000)

    monkeypatch.setattr(maintenance, "vacuum_into", leaky)
    with pytest.raises(BackupError):
        await create_backup(env.settings, kind="hourly", clock=env.clock)
    [row] = backup_rows(env.db_path)
    assert SECRETS[0] not in row["error"]
    assert len(row["error"]) <= 500
    assert SECRETS[0] not in audit_rows(env.db_path, "backup.failed")[0]["diff_json"]


async def test_failure_to_record_ok_removes_the_file_and_marks_failed(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_record = audit.record

    async def flaky(session: Any, **kwargs: Any) -> Any:
        if kwargs["action"] == "backup.create":
            raise RuntimeError("audit table is on fire")
        return await real_record(session, **kwargs)

    monkeypatch.setattr(audit, "record", flaky)
    with pytest.raises(BackupError, match="on fire"):
        await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert listing(env.backups_dir) == []  # an unrecorded file would never be rotated
    assert leftover_workdirs(env.tmp_path) == []
    [row] = backup_rows(env.db_path)
    assert row["status"] == "failed"  # the failed write was rolled back, the failure recorded


async def test_cancelling_the_caller_still_cleans_up_in_the_worker_thread(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    real = maintenance.vacuum_into

    def slow(db_path: Any, dest: Any) -> Path:
        started.set()
        release.wait(5)
        return real(db_path, dest)

    real_rmtree = shutil.rmtree

    def rmtree_then_signal(*args: Any, **kwargs: Any) -> None:
        real_rmtree(*args, **kwargs)
        finished.set()

    monkeypatch.setattr(maintenance, "vacuum_into", slow)
    monkeypatch.setattr(shutil, "rmtree", rmtree_then_signal)
    task = asyncio.create_task(create_backup(env.settings, kind="hourly", clock=env.clock))
    assert await asyncio.to_thread(started.wait, 10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()  # the thread runs on, notices the cancellation and removes its own plaintext
    assert await asyncio.to_thread(finished.wait, 10), "the worker thread never finished"
    assert leftover_workdirs(env.tmp_path) == []
    assert listing(env.backups_dir) == []  # nothing was published
    # the row stays "running": retention marks it failed once it is stale (see retention tests)
    assert backup_rows(env.db_path)[0]["status"] == "running"


# --- concurrency --------------------------------------------------------------------------------


async def test_no_write_transaction_is_held_during_the_snapshot(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    observed: dict[str, Any] = {}
    real = maintenance.vacuum_into

    def probe(db_path: Any, dest: Any) -> Path:
        with closing(sqlite3.connect(db_path, timeout=0.3, isolation_level=None)) as other:
            other.execute("BEGIN IMMEDIATE")  # raises "database is locked" if a writer holds it
            observed["running_row"] = other.execute(
                "SELECT status FROM backups ORDER BY id DESC LIMIT 1"
            ).fetchone()[0]
            other.execute("ROLLBACK")
        return real(db_path, dest)

    monkeypatch.setattr(maintenance, "vacuum_into", probe)
    await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert observed["running_row"] == "running"  # committed before the snapshot started


async def test_a_concurrent_writer_still_yields_a_consistent_backup(
    env: BackupEnv,
    engine: AsyncEngine,
    sessionmaker: async_sessionmaker[Any],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A task commits pairs of rows (two audit rows per transaction) while the backup runs."""
    await seed_database(sessionmaker, users=1)
    stop = asyncio.Event()
    committed = 0

    async def writer() -> None:
        nonlocal committed
        while not stop.is_set():
            async with write_tx(sessionmaker) as session:
                n = committed
                await audit.record(session, actor="worker", action=f"pair.a.{n}", now=1)
                await audit.record(session, actor="worker", action=f"pair.b.{n}", now=1)
            committed += 1
            await asyncio.sleep(0)

    task = asyncio.create_task(writer())
    real = maintenance.vacuum_into
    progress: dict[str, int] = {}

    def waits_for_writes_then_snapshots(db_path: Any, dest: Any) -> Path:
        progress["at_start"] = committed
        deadline = time.monotonic() + 10
        # The writer can only make progress if the backup holds no write lock.
        while committed < progress["at_start"] + 25 and time.monotonic() < deadline:
            time.sleep(0.01)
        progress["before_snapshot"] = committed
        out = real(db_path, dest)
        progress["after_snapshot"] = committed
        return out

    monkeypatch.setattr(maintenance, "vacuum_into", waits_for_writes_then_snapshots)
    try:
        result = await create_backup(
            env.settings, kind="hourly", clock=env.clock, sessionmaker=sessionmaker
        )
    finally:
        stop.set()
        await task

    assert progress["before_snapshot"] >= progress["at_start"] + 25
    assert committed >= progress["before_snapshot"]

    restored = tmp_path / "restored.db"
    await backup_domain.restore_backup(
        result.path, env.key.identity_file, restored, clock=env.clock
    )
    a_side = {
        r["action"].split(".")[2] for r in audit_rows(restored) if r["action"].startswith("pair.a.")
    }
    b_side = {
        r["action"].split(".")[2] for r in audit_rows(restored) if r["action"].startswith("pair.b.")
    }
    assert len(a_side) >= 25
    assert a_side == b_side  # every transaction is either wholly in the snapshot or not at all
    assert len(a_side) <= committed


async def test_two_backups_in_a_row_each_get_their_own_row_and_file(env: BackupEnv) -> None:
    first = await create_backup(env.settings, kind="hourly", clock=env.clock)
    env.clock.advance(3600)
    second = await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert first.path != second.path
    assert listing(env.backups_dir) == sorted([first.path.name, second.path.name])
    rows = backup_rows(env.db_path)
    assert [r["status"] for r in rows] == ["ok", "ok"]
    # the second snapshot contains the first backup's finished row
    assert second.row_counts["backups"] == 2
    expected = datetime.fromtimestamp(START.timestamp() + 3600, UTC).strftime("%Y%m%dT%H%M%SZ")
    assert second.path.name == f"hourly-{expected}.sqlite.zst.age"


async def test_the_backups_table_stays_consistent_with_the_orm(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    result = await create_backup(
        env.settings, kind="daily", clock=env.clock, sessionmaker=sessionmaker
    )
    async with sessionmaker() as session:
        row = await session.get(Backup, result.backup_id)
    assert row is not None
    assert row.integrity_ok is True
    assert row.status == "ok"
    assert row.kind == "daily"
    assert row.uploaded_at is None
    assert row.gcs_uri is None
