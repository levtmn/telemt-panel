"""``apply_retention``: which files go, which never go, and the housekeeping around it."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from mtpanel.domain import backup as backup_domain
from mtpanel.domain.backup import apply_retention, create_backup, verify_backup
from mtpanel.timeutil import FakeClock
from tests.unit.test_backup_support import (
    DAY,
    HOUR,
    START,
    BackupEnv,
    audit_rows,
    backup_rows,
    listing,
    make_env,
    plant_backup,
)

NOW = int(START.timestamp())


@pytest.fixture
def env(tmp_path: Path, migrated_db_path: Path) -> BackupEnv:
    return make_env(tmp_path, migrated_db_path)


def _names(env: BackupEnv, kind: str) -> list[str]:
    return sorted(n for n in listing(env.backups_dir) if n.startswith(f"{kind}-"))


def _row(env: BackupEnv, backup_id: int) -> dict[str, Any]:
    return next(r for r in backup_rows(env.db_path) if r["id"] == backup_id)


# --- hourly -----------------------------------------------------------------------------------


async def test_hourly_keeps_the_newest_n_files(env: BackupEnv) -> None:
    planted = [plant_backup(env, kind="hourly", ts=NOW - i * HOUR) for i in range(60)]
    result = await apply_retention(env.settings, clock=env.clock)  # hourly_keep defaults to 48

    assert len(result.deleted) == 12
    assert result.kept == 48
    assert result.failed == ()
    assert len(_names(env, "hourly")) == 48
    # the 12 oldest are gone, the 48 newest are all still there
    for index, (backup_id, path) in enumerate(planted):
        assert path is not None
        assert path.exists() == (index < 48)
        row = _row(env, backup_id)
        assert row["status"] == "ok"  # history stays
        assert (row["local_path"] is not None) == (index < 48)
    [entry] = audit_rows(env.db_path, "backup.retention")
    assert entry["actor"] == "cli"
    assert "удалено 12" in entry["summary"]


async def test_hourly_keep_is_configurable(env: BackupEnv) -> None:
    for i in range(6):
        plant_backup(env, kind="hourly", ts=NOW - i * HOUR)
    result = await apply_retention(env.with_backup(hourly_keep=2), clock=env.clock)
    assert len(result.deleted) == 4
    assert len(_names(env, "hourly")) == 2
    expected_newest = backup_domain.backup_filename("hourly", NOW)
    assert expected_newest in _names(env, "hourly")


@pytest.mark.parametrize("keep", [0, -5])
async def test_zero_or_negative_hourly_keep_still_protects_the_newest(
    env: BackupEnv, keep: int
) -> None:
    for i in range(4):
        plant_backup(env, kind="hourly", ts=NOW - i * HOUR)
    result = await apply_retention(env.with_backup(hourly_keep=keep), clock=env.clock)
    assert len(result.deleted) == 3
    assert _names(env, "hourly") == [backup_domain.backup_filename("hourly", NOW)]


async def test_nothing_to_delete_changes_nothing_and_writes_no_audit(env: BackupEnv) -> None:
    for i in range(3):
        plant_backup(env, kind="hourly", ts=NOW - i * HOUR)
    result = await apply_retention(env.settings, clock=env.clock)
    assert result.deleted == ()
    assert result.kept == 3
    assert audit_rows(env.db_path, "backup.retention") == []


# --- daily ------------------------------------------------------------------------------------


async def test_daily_is_kept_for_keep_local_days(env: BackupEnv) -> None:
    planted = {age: plant_backup(env, kind="daily", ts=NOW - age * DAY) for age in range(0, 21)}
    # one second older than the boundary, and exactly on it
    just_over = plant_backup(env, kind="daily", ts=NOW - 14 * DAY - 1)
    result = await apply_retention(env.settings, clock=env.clock)  # keep_local_days defaults to 14

    for age, (_id, path) in planted.items():
        assert path is not None
        assert path.exists() == (age <= 14), f"daily backup {age} days old"
    assert just_over[1] is not None
    assert not just_over[1].exists()
    assert len(result.deleted) == 6 + 1  # ages 15..20 plus the one that is a second too old


async def test_daily_window_follows_the_injected_clock(env: BackupEnv) -> None:
    _id, path = plant_backup(env, kind="daily", ts=NOW - 10 * DAY)
    plant_backup(env, kind="daily", ts=NOW)  # a newer daily, so the old one is not the newest
    assert path is not None
    await apply_retention(env.settings, clock=env.clock)
    assert path.exists()  # 10 days old: kept
    env.clock.advance(5 * DAY)  # now 15 days old
    await apply_retention(env.settings, clock=env.clock)
    assert not path.exists()


# --- pre_upgrade ------------------------------------------------------------------------------


async def test_pre_upgrade_keeps_the_newest_five(env: BackupEnv) -> None:
    planted = [plant_backup(env, kind="pre_upgrade", ts=NOW - i * DAY) for i in range(8)]
    result = await apply_retention(env.settings, clock=env.clock)
    assert len(result.deleted) == 3
    for index, (_id, path) in enumerate(planted):
        assert path is not None
        assert path.exists() == (index < 5)


async def test_unencrypted_pre_upgrade_snapshots_are_rotated_in_their_own_directory(
    env: BackupEnv,
) -> None:
    planted = [
        plant_backup(env, kind="pre_upgrade", ts=NOW - i * DAY, encrypted=False) for i in range(7)
    ]
    result = await apply_retention(env.settings, clock=env.clock)
    assert len(result.deleted) == 2
    assert [p.exists() for _id, p in planted if p is not None] == [True] * 5 + [False] * 2
    assert not env.backups_dir.exists()


# --- the newest ok backup is sacred -----------------------------------------------------------


async def test_the_newest_ok_backup_of_each_kind_is_never_deleted(env: BackupEnv) -> None:
    ancient = NOW - 400 * DAY
    _hid, hourly = plant_backup(env, kind="hourly", ts=ancient)
    _did, daily = plant_backup(env, kind="daily", ts=ancient)
    _pid, pre = plant_backup(env, kind="pre_upgrade", ts=ancient)
    result = await apply_retention(
        env.with_backup(hourly_keep=0, keep_local_days=0), clock=env.clock
    )
    assert result.deleted == ()
    for path in (hourly, daily, pre):
        assert path is not None
        assert path.exists()


async def test_failed_and_running_rows_never_count_as_the_newest_ok(env: BackupEnv) -> None:
    ok_old = plant_backup(env, kind="hourly", ts=NOW - 5 * HOUR)
    ok_older = plant_backup(env, kind="hourly", ts=NOW - 6 * HOUR)
    plant_backup(env, kind="hourly", ts=NOW - 1 * HOUR, status="failed", with_file=False)
    plant_backup(env, kind="hourly", ts=NOW, status="running", with_file=False)
    result = await apply_retention(env.with_backup(hourly_keep=1), clock=env.clock)
    assert result.deleted == (backup_domain.backup_filename("hourly", NOW - 6 * HOUR),)
    assert ok_old[1] is not None
    assert ok_old[1].exists()  # the newest *ok* file survives although two newer rows exist
    assert ok_older[1] is not None
    assert not ok_older[1].exists()


async def test_a_row_without_its_file_is_not_the_protected_newest(env: BackupEnv) -> None:
    kept = plant_backup(env, kind="hourly", ts=NOW - 2 * HOUR)
    plant_backup(env, kind="hourly", ts=NOW - 3 * HOUR)
    plant_backup(env, kind="hourly", ts=NOW, with_file=False)  # file was removed by hand
    await apply_retention(env.with_backup(hourly_keep=1), clock=env.clock)
    assert kept[1] is not None
    assert kept[1].exists()  # the newest ok backup that actually exists on disk


# --- what retention must leave alone ----------------------------------------------------------


async def test_files_that_are_not_ours_or_not_recorded_are_never_touched(env: BackupEnv) -> None:
    env.backups_dir.mkdir()
    for i in range(3):
        plant_backup(env, kind="hourly", ts=NOW - i * HOUR)
    stray = {
        # our naming scheme, but no row records it
        backup_domain.backup_filename("hourly", NOW - 400 * DAY): b"unrecorded",
        # produced by hostconf.sh (shell script): other scheme, not in the table
        "20200101T000000Z-hostconf.tar.zst.age": b"hostconf",
        "notes.txt": b"hands off",
        "hourly-20200101T000000Z.sqlite.zst.age.bak": b"copy",
        "HOURLY-20200101T000000Z.sqlite.zst.age": b"case",
        "hourly-2020-01-01.sqlite.zst.age": b"other date format",
        ".hourly-20200101T000000Z.sqlite.zst.age": b"hidden",
    }
    for name, content in stray.items():
        (env.backups_dir / name).write_bytes(content)
    result = await apply_retention(env.with_backup(hourly_keep=1), clock=env.clock)
    assert len(result.deleted) == 2
    for name, content in stray.items():
        assert (env.backups_dir / name).read_bytes() == content


async def test_rows_with_foreign_names_or_mismatched_kinds_are_ignored(env: BackupEnv) -> None:
    victim = env.tmp_path / "precious.txt"
    victim.write_text("do not delete")
    env.backups_dir.mkdir()
    (env.backups_dir / "passwd").write_text("not a backup")
    # a row that points at some other file entirely
    plant_backup(env, kind="hourly", ts=NOW - 10 * HOUR, with_file=False, local_name="passwd")
    plant_backup(env, kind="hourly", ts=NOW, with_file=False, local_name="../precious.txt")
    # a row of kind "daily" whose file is named like an hourly one
    _id, path = plant_backup(env, kind="hourly", ts=NOW - 99 * HOUR)
    import sqlite3

    with sqlite3.connect(env.db_path) as conn:
        conn.execute("UPDATE backups SET kind = 'daily' WHERE id = ?", (_id,))
    result = await apply_retention(
        env.with_backup(hourly_keep=0, keep_local_days=0), clock=env.clock
    )
    assert result.deleted == ()
    assert victim.read_text() == "do not delete"
    assert (env.backups_dir / "passwd").exists()
    assert path is not None
    assert path.exists()


async def test_symlinks_and_directories_with_our_names_are_not_deleted(
    env: BackupEnv, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"outside data")
    newest = plant_backup(env, kind="hourly", ts=NOW)
    link_id, link_path = plant_backup(env, kind="hourly", ts=NOW - 5 * HOUR)
    dir_id, dir_path = plant_backup(env, kind="hourly", ts=NOW - 6 * HOUR)
    assert link_path is not None
    assert dir_path is not None
    link_path.unlink()
    link_path.symlink_to(outside)
    dir_path.unlink()
    dir_path.mkdir()
    result = await apply_retention(env.with_backup(hourly_keep=1), clock=env.clock)
    assert result.deleted == ()
    assert outside.read_bytes() == b"outside data"
    assert link_path.is_symlink()
    assert dir_path.is_dir()
    assert newest[1] is not None
    assert newest[1].exists()
    assert _row(env, link_id)["local_path"] is not None
    assert _row(env, dir_id)["local_path"] is not None


async def test_a_file_that_cannot_be_deleted_is_reported_and_its_row_kept(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    [plant_backup(env, kind="hourly", ts=NOW - i * HOUR) for i in range(4)]
    stuck_name = backup_domain.backup_filename("hourly", NOW - 2 * HOUR)
    stuck_id = next(r["id"] for r in backup_rows(env.db_path) if r["started_at"] == NOW - 2 * HOUR)
    real_unlink = Path.unlink

    def unlink(self: Path, missing_ok: bool = False) -> None:
        if self.name == stuck_name:
            raise PermissionError(13, "Permission denied")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", unlink)
    result = await apply_retention(env.with_backup(hourly_keep=1), clock=env.clock)
    assert [name for name, _err in result.failed] == [stuck_name]
    assert "Permission denied" in result.failed[0][1]
    assert len(result.deleted) == 2
    assert _row(env, stuck_id)["local_path"] is not None  # still recorded: it is still there
    assert result.kept == 2  # the newest plus the stuck one
    [entry] = audit_rows(env.db_path, "backup.retention")
    assert stuck_name in entry["diff_json"]


async def test_a_file_that_vanished_between_listing_and_deleting_only_updates_the_row(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    [plant_backup(env, kind="hourly", ts=NOW - i * HOUR) for i in range(3)]
    real_unlink = Path.unlink
    vanished = backup_domain.backup_filename("hourly", NOW - 2 * HOUR)

    def unlink(self: Path, missing_ok: bool = False) -> None:
        if self.name == vanished:
            real_unlink(self)  # somebody else removes it first ...
            raise FileNotFoundError(2, "No such file or directory")  # ... and we notice
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", unlink)
    result = await apply_retention(env.with_backup(hourly_keep=1), clock=env.clock)
    assert result.failed == ()
    assert len(result.deleted) == 2


# --- housekeeping -----------------------------------------------------------------------------


async def test_stale_running_rows_are_marked_failed(env: BackupEnv) -> None:
    stale, _ = plant_backup(
        env, kind="hourly", ts=NOW - 7 * HOUR, status="running", with_file=False
    )
    fresh, _ = plant_backup(
        env, kind="hourly", ts=NOW - 1 * HOUR, status="running", with_file=False
    )
    result = await apply_retention(env.settings, clock=env.clock)
    assert result.stale_running_marked == 1
    stale_row = _row(env, stale)
    assert stale_row["status"] == "failed"
    assert "interrupted" in stale_row["error"]
    assert stale_row["finished_at"] == NOW
    assert _row(env, fresh)["status"] == "running"
    [entry] = audit_rows(env.db_path, "backup.retention")
    assert '"stale_running_marked":1' in entry["diff_json"]


async def test_abandoned_work_directories_and_part_files_are_removed(env: BackupEnv) -> None:
    env.backups_dir.mkdir()
    old, fresh = NOW - 7 * HOUR, NOW - 1 * HOUR

    def make_dir(name: str, mtime: int) -> Path:
        directory = env.state_dir / name
        directory.mkdir(mode=0o700)
        (directory / "snapshot.sqlite").write_bytes(b"plaintext snapshot")
        os.utime(directory, (mtime, mtime))
        return directory

    def make_part(name: str, mtime: int) -> Path:
        part = env.backups_dir / name
        part.write_bytes(b"partial")
        os.utime(part, (mtime, mtime))
        return part

    old_dir = make_dir(".backup-aaaa1111", old)
    fresh_dir = make_dir(".backup-bbbb2222", fresh)
    unrelated_dir = make_dir(".other-cccc3333", old)
    old_part = make_part(".hourly-20260101T000000Z.sqlite.zst.age.part", old)
    fresh_part = make_part(".hourly-20260101T010000Z.sqlite.zst.age.part", fresh)
    hostconf_part = make_part(".20260101T000000Z-hostconf.tar.zst.age.part", old)

    result = await apply_retention(env.settings, clock=env.clock)

    assert result.stale_temp_removed == 2
    assert not old_dir.exists()
    assert not old_part.exists()
    assert fresh_dir.exists()
    assert fresh_part.exists()
    assert unrelated_dir.exists()  # not our prefix
    assert hostconf_part.exists()  # written by hostconf.sh, which cleans up after itself


async def test_symlinked_work_directories_are_not_followed(env: BackupEnv) -> None:
    target = env.tmp_path / "keep-me"
    target.mkdir()
    (target / "file").write_text("data")
    link = env.state_dir / ".backup-linked"
    link.symlink_to(target, target_is_directory=True)
    os.utime(link, (NOW - 9 * HOUR, NOW - 9 * HOUR), follow_symlinks=False)
    await apply_retention(env.settings, clock=env.clock)
    assert (target / "file").read_text() == "data"


# --- end to end with real backups -------------------------------------------------------------


async def test_retention_after_real_backups_keeps_the_newest_restorable_one(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    clock = FakeClock(START)
    created = []
    for _ in range(4):
        created.append(
            await create_backup(env.settings, kind="hourly", clock=clock, sessionmaker=sessionmaker)
        )
        clock.advance(HOUR)
    result = await apply_retention(
        env.with_backup(hourly_keep=2), clock=clock, sessionmaker=sessionmaker
    )
    assert len(result.deleted) == 2
    assert [p.path.exists() for p in created] == [False, False, True, True]
    newest = created[-1]
    assert verify_backup(newest.path, env.key.identity_file).row_counts == dict(newest.row_counts)
    rows = backup_rows(env.db_path)
    assert [r["local_path"] is None for r in rows] == [True, True, False, False]
    assert {r["status"] for r in rows} == {"ok"}
