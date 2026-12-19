"""Regression tests added by the independent review of the backup package.

Each test pins a defect (or a weak spot) found while attacking the implementation with the
data-safety lens: concurrent runs, killed processes, hostile directory contents, and mutations of
the code that the original tests did not notice.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import closing
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker
from typer.testing import CliRunner

from mtpanel import cli
from mtpanel.cli_cmds import backup as backup_cmd
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.db.models import Setting
from mtpanel.domain import backup as backup_domain
from mtpanel.domain import restore as restore_domain
from mtpanel.domain.backup import (
    BackupError,
    TargetExistsError,
    create_backup,
    restore_backup,
    verify_backup,
)
from mtpanel.timeutil import FakeClock, msk_day
from tests.unit.test_backup_support import (
    START_NAME_STAMP,
    BackupEnv,
    backup_rows,
    leftover_workdirs,
    listing,
    make_env,
    mode_of,
    plant_backup,
    put,
    setting_value,
)


@pytest.fixture
def env(tmp_path: Path, migrated_db_path: Path) -> BackupEnv:
    return make_env(tmp_path, migrated_db_path)


# --- concurrent runs --------------------------------------------------------------------------


async def test_a_losing_backup_never_removes_the_part_file_of_a_concurrent_one(
    env: BackupEnv,
) -> None:
    """A run that finds the ``.part`` of its own name taken must leave that file alone.

    Before the fix the cleanup ``finally`` unlinked the hidden file unconditionally, so a second
    run of the same kind in the same second destroyed the first run's half-written backup.
    """
    part = env.backups_dir / f".hourly-{START_NAME_STAMP}.sqlite.zst.age.part"
    put(part, b"another process is writing this")
    with pytest.raises(BackupError, match="another backup process") as caught:
        await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert caught.value.backup_id is not None
    assert part.read_bytes() == b"another process is writing this"
    assert listing(env.backups_dir) == [part.name]  # no final file, nothing else
    assert leftover_workdirs(env.tmp_path) == []
    [row] = backup_rows(env.db_path)
    assert row["status"] == "failed"
    assert row["local_path"] is None


async def test_concurrent_backups_of_the_same_name_yield_exactly_one_good_file(
    env: BackupEnv,
) -> None:
    """Four runs race for ``hourly-<same second>``: one wins, none corrupts or deletes another."""
    outcomes = await asyncio.gather(
        *(create_backup(env.settings, kind="hourly", clock=env.clock) for _ in range(4)),
        return_exceptions=True,
    )
    winners = [o for o in outcomes if isinstance(o, backup_domain.BackupResult)]
    losers = [o for o in outcomes if not isinstance(o, backup_domain.BackupResult)]
    assert len(winners) == 1, outcomes
    assert all(isinstance(o, BackupError) for o in losers), outcomes
    [winner] = winners
    assert listing(env.backups_dir) == [winner.path.name]  # no stray .part
    assert leftover_workdirs(env.tmp_path) == []
    verified = verify_backup(winner.path, env.key.identity_file)
    assert verified.row_counts["backups"] >= 1
    rows = backup_rows(env.db_path)
    assert sorted(r["status"] for r in rows) == ["failed", "failed", "failed", "ok"]
    ok = next(r for r in rows if r["status"] == "ok")
    assert ok["local_path"] == str(winner.path)
    assert all(r["local_path"] is None for r in rows if r["status"] == "failed")


# --- restore --replace: the moved-aside database must stay a usable database --------------------

_CRASH_WITH_UNCHECKPOINTED_COMMIT = """
import os, sqlite3, sys
conn = sqlite3.connect(sys.argv[1], isolation_level=None)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA wal_autocheckpoint=0")
conn.execute(
    "INSERT INTO settings (key, value_json, updated_at, updated_by) "
    "VALUES ('late.commit', '1', 1, 'test')"
)
os._exit(0)  # a crash: the commit lives only in the -wal file
"""


def crash_leaving_an_uncheckpointed_wal(db_path: Path) -> None:
    subprocess.run(  # noqa: S603
        [sys.executable, "-c", _CRASH_WITH_UNCHECKPOINTED_COMMIT, str(db_path)], check=True
    )


def late_commit_count(db_path: Path) -> int:
    with closing(sqlite3.connect(db_path)) as conn:
        row = conn.execute("SELECT count(*) FROM settings WHERE key = 'late.commit'").fetchone()
    return int(row[0])


async def test_the_moved_aside_database_still_shows_the_commits_that_lived_in_its_wal(
    env: BackupEnv,
) -> None:
    """``--replace`` over a live WAL database must not strand the newest commits.

    The ``-wal`` has to be renamed to ``<aside database>-wal``: that is the only name SQLite looks
    for. The original naming (``mtpanel.db-wal.pre-restore-X``) left the committed-but-not-
    checkpointed transactions invisible when the old database was opened for a post-mortem.
    """
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    crash_leaving_an_uncheckpointed_wal(env.db_path)
    wal = env.db_path.with_name(env.db_path.name + "-wal")
    assert wal.stat().st_size > 0  # (opening the database here would fold the WAL away)

    restored = await restore_backup(
        result.path, env.key.identity_file, env.db_path, replace=True, clock=env.clock
    )

    stamp = "20261007T060000Z"
    assert {p.name for p in restored.moved_aside} >= {
        f"mtpanel.db.pre-restore-{stamp}",
        f"mtpanel.db.pre-restore-{stamp}-wal",
    }
    aside = env.db_path.with_name(f"mtpanel.db.pre-restore-{stamp}")
    assert late_commit_count(aside) == 1  # the WAL travelled with the database
    assert late_commit_count(env.db_path) == 0  # the restored database is the backup's state


async def test_a_stale_rollback_journal_is_treated_like_a_stale_wal(
    env: BackupEnv, tmp_path: Path
) -> None:
    """A hot ``-journal`` next to a fresh database file would be rolled back *into* it."""
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    target = tmp_path / "restored" / "mtpanel.db"
    journal = target.with_name(target.name + "-journal")
    put(journal, b"hot journal of some earlier database")
    with pytest.raises(TargetExistsError, match=r"mtpanel\.db-journal"):
        await restore_backup(result.path, env.key.identity_file, target, clock=env.clock)
    assert not target.exists()
    assert journal.read_bytes() == b"hot journal of some earlier database"

    restored = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )
    assert not journal.exists()
    [aside] = restored.moved_aside
    assert aside.name == "mtpanel.db.pre-restore-20261007T060000Z-journal"
    assert aside.read_bytes() == b"hot journal of some earlier database"
    assert setting_value(target, "restore.safe_mode") is not None


async def test_a_second_aside_never_pairs_with_the_wal_of_the_first(
    env: BackupEnv, tmp_path: Path
) -> None:
    """Generation 0 moved aside with a WAL, generation 1 without one: no cross-pairing."""
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    target = tmp_path / "restored" / "mtpanel.db"
    put(target, b"generation 0")
    put(target.with_name(target.name + "-wal"), b"wal of generation 0")
    first = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )
    second = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )  # no -wal this time
    stamp = "20261007T060000Z"
    assert {p.name for p in first.moved_aside} == {
        f"mtpanel.db.pre-restore-{stamp}",
        f"mtpanel.db.pre-restore-{stamp}-wal",
    }
    assert {p.name for p in second.moved_aside} == {f"mtpanel.db.pre-restore-{stamp}-1"}


# --- the hourly timer end to end -----------------------------------------------------------------


async def test_hourly_runs_with_auto_kind_and_retention_leave_the_documented_shape(
    env: BackupEnv,
) -> None:
    """What ``mtpanel backup create`` (kind auto) does every hour, for four days.

    The expected file set is computed here from the run times alone, independently of the code:
    one ``daily`` for the first run of each Moscow day (the first ever run counts), every other
    run is ``hourly``; retention keeps the newest ``hourly_keep`` hourly files and the dailies
    younger than ``keep_local_days`` (plus the newest daily).
    """
    settings = env.with_backup(hourly_keep=5, keep_local_days=2)
    engine = make_engine(env.db_path)
    sm = make_sessionmaker(engine)
    start = int(env.clock.now())
    runs = 96
    try:
        for _ in range(runs):
            kind = await backup_domain.choose_kind(sm, clock=env.clock)
            await create_backup(settings, kind=kind, clock=env.clock, sessionmaker=sm)
            await backup_domain.apply_retention(settings, clock=env.clock, sessionmaker=sm)
            last_run = int(env.clock.now())
            env.clock.advance(3600)
    finally:
        await engine.dispose()

    times = [start + i * 3600 for i in range(runs)]
    dailies = [times[0]] + [
        later for earlier, later in pairwise(times) if msk_day(later) != msk_day(earlier)
    ]
    hourlies = [t for t in times if t not in dailies]
    cutoff = last_run - 2 * 86400
    expected = {backup_domain.backup_filename("hourly", t) for t in hourlies[-5:]} | {
        backup_domain.backup_filename("daily", t) for t in dailies if t >= cutoff
    }
    assert len(dailies) == 5
    assert expected  # sanity: 5 hourly + 2 daily
    assert set(listing(env.backups_dir)) == expected
    newest = env.backups_dir / backup_domain.backup_filename("hourly", times[-1])
    assert verify_backup(newest, env.key.identity_file).row_counts["backups"] >= 1
    statuses = {r["status"] for r in backup_rows(env.db_path)}
    assert statuses == {"ok"}


# --- modes must not depend on the process umask --------------------------------------------------


@pytest.mark.parametrize("umask", [0o000, 0o027, 0o077])
async def test_file_and_directory_modes_do_not_depend_on_the_umask(
    env: BackupEnv, umask: int
) -> None:
    """``mtpanel-upload`` reads the backup through the group bit: a strict umask must not hide it.

    Under ``umask 077`` the naive ``open(..., 0o640)`` yields ``0600``; the uploader (a different
    uid, same group) would then fail on every file. An untouched mode also must not leak ``0644``
    under ``umask 000``.
    """
    old = os.umask(umask)
    try:
        encrypted = await create_backup(env.settings, kind="hourly", clock=env.clock)
        env.clock.advance(1)
        plain = await create_backup(
            env.with_backup(age_recipients=[]), kind="pre_upgrade", clock=env.clock
        )
    finally:
        os.umask(old)
    assert mode_of(encrypted.path) == 0o640
    assert mode_of(env.backups_dir) == 0o750  # created by the backup: the production mode
    assert not plain.encrypted
    assert mode_of(plain.path) == 0o600
    assert mode_of(env.snapshots_dir) == 0o700


# --- a really killed process ---------------------------------------------------------------------

_KILLED_MID_WRITE = """
import asyncio, pathlib, sys, time

import pyrage
from pyrage import x25519

from mtpanel.config import Backup, Paths, Settings
from mtpanel.domain import backup as backup_domain
from mtpanel.timeutil import FakeClock

state = pathlib.Path(sys.argv[1])
settings = Settings(
    env="dev",
    base_url="http://127.0.0.1:8000",
    paths=Paths(state_dir=state),
    backup=Backup(age_recipients=[sys.argv[2]]),
)


def stall(stream, sink, recipients):
    sink.write(backup_domain.AGE_MAGIC + b"\\nhalf of the ciphertext")
    sink.flush()
    (state / "ready").write_text("1")
    time.sleep(120)


pyrage.encrypt_io = stall
asyncio.run(backup_domain.create_backup(settings, kind="hourly", clock=FakeClock(1_791_000_000)))
"""


async def test_a_sigkilled_backup_leaves_no_file_the_uploader_or_a_restore_would_take(
    env: BackupEnv,
) -> None:
    """Crash safety with a real process: ``kill -9`` half-way through writing the ciphertext.

    Only a hidden ``.part`` may remain next to the (absent) final name, so ``upload.sh`` (which
    globs ``*.age``) and ``retention`` (which needs a recorded ``ok`` row) never see a half
    written backup; the leftovers (the plaintext snapshot in a 0700 directory included) are
    swept once they are old enough, and the row is closed as failed.
    """
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        _KILLED_MID_WRITE,
        str(env.tmp_path),
        env.key.public,
    )
    try:
        ready = env.tmp_path / "ready"
        for _ in range(600):
            if ready.exists():
                break
            await asyncio.sleep(0.05)
        assert ready.exists(), "the child never reached the encryption step"
        proc.kill()
    finally:
        await proc.wait()

    names = listing(env.backups_dir)
    assert [n for n in names if n.endswith(".age")] == []  # nothing the uploader globs
    [part] = names
    assert part.startswith(".hourly-")
    assert part.endswith(".sqlite.zst.age.part")
    [workdir] = leftover_workdirs(env.tmp_path)
    assert mode_of(env.tmp_path / workdir) == 0o700  # the plaintext snapshot is private
    [row] = backup_rows(env.db_path)
    assert row["status"] == "running"  # the dead process could not close its own row

    later = FakeClock(datetime.fromtimestamp(time.time() + 7 * 3600, UTC))
    outcome = await backup_domain.apply_retention(env.settings, clock=later)
    assert outcome.stale_running_marked == 1
    assert outcome.stale_temp_removed == 2  # the work directory and the .part file
    assert listing(env.backups_dir) == []
    assert leftover_workdirs(env.tmp_path) == []
    [row] = backup_rows(env.db_path)
    assert row["status"] == "failed"
    assert "interrupted" in row["error"]


# --- retention: a weak spot of the original test -------------------------------------------------


async def test_a_row_whose_kind_disagrees_with_its_file_name_never_deletes_that_file(
    env: BackupEnv,
) -> None:
    """The original test used the only ``daily`` row, which is protected as the newest anyway.

    Here a newer proper daily exists, so the mismatched row would be an expiry candidate
    (``started_at`` 30 days old, ``keep_local_days`` 14) if the kind recorded in the table were
    trusted over the kind in the file name.
    """
    now = int(env.clock.now())
    plant_backup(env, kind="daily", ts=now)
    mismatched_id, mismatched_path = plant_backup(env, kind="hourly", ts=now - 30 * 86400)
    assert mismatched_path is not None
    with closing(sqlite3.connect(env.db_path)) as conn:
        conn.execute("UPDATE backups SET kind = 'daily' WHERE id = ?", (mismatched_id,))
        conn.commit()
    outcome = await backup_domain.apply_retention(env.settings, clock=env.clock)
    assert outcome.deleted == ()
    assert mismatched_path.exists()
    row = next(r for r in backup_rows(env.db_path) if r["id"] == mismatched_id)
    assert row["local_path"] == str(mismatched_path)


async def test_only_pre_upgrade_snapshots_may_exist_unencrypted_so_nothing_else_is_deleted(
    env: BackupEnv,
) -> None:
    """``hourly-<ts>.sqlite.zst`` (no ``.age``) is not a name this tool ever writes."""
    now = int(env.clock.now())
    plant_backup(env, kind="hourly", ts=now)
    _row_id, odd = plant_backup(env, kind="hourly", ts=now - 5 * 3600, encrypted=False)
    assert odd is not None
    assert odd.parent == env.snapshots_dir
    outcome = await backup_domain.apply_retention(env.with_backup(hourly_keep=1), clock=env.clock)
    assert outcome.deleted == ()
    assert odd.exists()


# --- recovery-time friction ----------------------------------------------------------------------


def test_an_identity_file_with_a_byte_order_mark_and_crlf_line_ends_still_parses(
    env: BackupEnv,
) -> None:
    """A key copied through a Windows editor must not block a disaster recovery."""
    damaged = env.tmp_path / "damaged-key.txt"
    damaged.write_bytes(
        b"\xef\xbb\xbf# created: yesterday\r\n# public key: x\r\n"
        + env.key.secret.encode()
        + b"\r\n"
    )
    [identity] = backup_domain.load_identities(damaged)
    assert str(identity.to_public()) == env.key.public


async def test_the_backup_contains_commits_that_exist_only_in_the_wal(
    env: BackupEnv, tmp_path: Path
) -> None:
    """A raw copy of the main file would silently lose them; ``VACUUM INTO`` does not.

    The writer "crashes" (``os._exit``) right after a commit, so the transaction lives in the
    ``-wal`` file only and the main database file does not contain it.
    """
    crash_leaving_an_uncheckpointed_wal(env.db_path)
    wal = env.db_path.with_name(env.db_path.name + "-wal")
    assert wal.stat().st_size > 0
    raw = tmp_path / "raw-copy.db"
    raw.write_bytes(env.db_path.read_bytes())  # what a naive file copy would have backed up
    assert late_commit_count(raw) == 0

    result = await create_backup(env.settings, kind="hourly", clock=env.clock)

    restored = tmp_path / "restored" / "mtpanel.db"
    await restore_backup(result.path, env.key.identity_file, restored, clock=env.clock)
    assert late_commit_count(restored) == 1


async def test_a_decrypted_database_abandoned_by_a_killed_restore_is_swept(env: BackupEnv) -> None:
    """``backup restore`` stages the plaintext database as ``.<db>.restore-<hex>`` next to it.

    A ``kill -9`` leaves that file (every user secret, mode 0600) behind; retention removes it
    once it is old enough, and only files of exactly that shape.
    """
    now = int(time.time())
    old_age = now - 7 * 3600
    stale = [
        env.db_path.with_name(f".{env.db_path.name}.restore-0123456789ab{suffix}")
        for suffix in ("", "-wal", "-shm")
    ]
    fresh = env.db_path.with_name(f".{env.db_path.name}.restore-ba9876543210")  # a live restore
    foreign = env.db_path.with_name(".other.db.restore-0123456789ab")
    lookalike = env.db_path.with_name(f".{env.db_path.name}.restore-0123456789ab.bak")
    for path in (*stale, fresh, foreign, lookalike):
        put(path, b"decrypted database")
    for path in (*stale, foreign, lookalike):
        os.utime(path, (old_age, old_age))

    outcome = await backup_domain.apply_retention(
        env.settings, clock=FakeClock(datetime.fromtimestamp(now, UTC))
    )

    assert outcome.stale_temp_removed == 3
    assert [p.exists() for p in stale] == [False, False, False]
    assert fresh.exists()
    assert foreign.exists()
    assert lookalike.exists()
    assert env.db_path.exists()


# --- two weak spots of the original create tests (found by mutation testing) ---------------------


async def test_cancelling_after_the_ciphertext_is_written_still_publishes_nothing(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker thread re-checks the cancellation right before the atomic publish.

    The original test cancelled while the snapshot was being taken, which the *first* check
    catches; here the complete ``.part`` already exists when the caller goes away.
    """
    written = threading.Event()
    release = threading.Event()
    cleaned = threading.Event()
    real_write = backup_domain._write_artifact
    real_rmtree = shutil.rmtree

    def write_then_wait(snapshot: Path, part: Path, job: Any) -> tuple[str, int]:
        out = real_write(snapshot, part, job)
        written.set()
        release.wait(10)
        return out

    def rmtree_then_signal(*args: Any, **kwargs: Any) -> None:
        real_rmtree(*args, **kwargs)
        cleaned.set()

    monkeypatch.setattr(backup_domain, "_write_artifact", write_then_wait)
    monkeypatch.setattr(shutil, "rmtree", rmtree_then_signal)
    task = asyncio.create_task(create_backup(env.settings, kind="hourly", clock=env.clock))
    assert await asyncio.to_thread(written.wait, 10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    assert await asyncio.to_thread(cleaned.wait, 10), "the worker thread never finished"
    assert listing(env.backups_dir) == []  # no final file, and the finished .part is gone too
    assert leftover_workdirs(env.tmp_path) == []


async def test_a_failure_after_the_publish_removes_the_finished_file_and_fails_the_backup(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the directory cannot be synced, durability is unproven: no ``ok`` row, no orphan file.

    A valid but unrecorded ``*.age`` would be uploaded by ``upload.sh`` and never rotated.
    """

    def broken_fsync(_directory: Path) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(backup_domain, "_fsync_dir", broken_fsync)
    with pytest.raises(BackupError, match="Input/output error"):
        await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert listing(env.backups_dir) == []
    assert leftover_workdirs(env.tmp_path) == []
    [row] = backup_rows(env.db_path)
    assert row["status"] == "failed"
    assert row["local_path"] is None


def test_cli_restore_with_replace_reminds_the_operator_about_the_old_plaintext_database(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The moved-aside old database is a plaintext copy of every secret nobody rotates."""
    monkeypatch.setattr(backup_cmd, "SystemClock", lambda: env.clock)
    runner = CliRunner()
    config = env.tmp_path / "mtpanel.toml"
    config.write_text(
        "\n".join(
            [
                'env = "dev"',
                'base_url = "http://127.0.0.1:8000"',
                f'[paths]\nstate_dir = "{env.tmp_path}"',
                f'[backup]\nage_recipients = ["{env.key.public}"]',
            ]
        ),
        encoding="utf-8",
    )
    created = runner.invoke(
        cli.app, ["backup", "create", "--kind", "hourly", "--config", str(config)]
    )
    assert created.exit_code == 0, created.output
    [source] = [p for p in env.backups_dir.iterdir() if p.name.endswith(".age")]
    target = put(env.tmp_path / "live" / "mtpanel.db", b"old live database")

    plain = runner.invoke(
        cli.app,
        [
            "backup",
            "restore",
            str(source),
            "--identity",
            str(env.key.identity_file),
            "--to",
            str(target),
        ],
    )
    assert plain.exit_code == 1  # refused: the target exists

    replaced = runner.invoke(
        cli.app,
        [
            "backup",
            "restore",
            str(source),
            "--identity",
            str(env.key.identity_file),
            "--to",
            str(target),
            "--replace",
        ],
    )
    assert replaced.exit_code == 0, replaced.output
    assert "old file moved aside" in replaced.stdout
    assert "delete them" in replaced.stdout


# --- safe mode seen through a long-lived session -------------------------------------------------


async def test_safe_mode_info_is_never_served_from_a_stale_identity_map(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    """A web or worker session outlives transactions; the flag row must be re-read every time.

    ``expire_on_commit=False`` keeps the ``Setting`` instance of an earlier read around. Another
    process (``mtpanel backup restore`` / ``safe-mode leave``) then changes the row; without
    ``populate_existing`` the old ``source`` would be reported.
    """
    async with sessionmaker() as long_lived:
        async with write_tx(sessionmaker) as writer:
            await restore_domain.enter_safe_mode(
                writer, actor="cli", source="backup:a", backup_taken_at=None, now=100
            )
        first = await restore_domain.safe_mode_info(long_lived)
        assert first is not None
        assert first.source == "backup:a"
        # A strong reference keeps the instance in the (weak-referencing) identity map, as a
        # request handler that holds the row would.
        held = await long_lived.get(Setting, restore_domain.SAFE_MODE_KEY)
        assert held is not None
        await long_lived.commit()  # end the read transaction; the instance stays cached

        with closing(sqlite3.connect(env.db_path)) as conn:
            conn.execute(
                "UPDATE settings SET value_json = ? WHERE key = ?",
                (
                    '{"entered_at":200,"source":"backup:b","backup_taken_at":150}',
                    "restore.safe_mode",
                ),
            )
            conn.commit()
        second = await restore_domain.safe_mode_info(long_lived)
        assert second is not None
        assert second.source == "backup:b"
        assert second.entered_at == 200
        assert held.value_json is not None  # (still referenced here)


async def test_an_orphaned_wal_aside_is_never_paired_with_a_later_database_aside(
    env: BackupEnv, tmp_path: Path
) -> None:
    """Generation 0: only a stray ``-wal`` is moved aside. Generation 1: a database without one.

    Both would get the tag of the same second; the later main file ``X`` must not be placed next
    to the earlier ``X-wal``, which SQLite would replay into it.
    """
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    target = tmp_path / "restored" / "mtpanel.db"
    put(target.with_name(target.name + "-wal"), b"orphaned wal of some other database")
    first = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )
    second = await restore_backup(
        result.path, env.key.identity_file, target, replace=True, clock=env.clock
    )
    stamp = "20261007T060000Z"
    assert [p.name for p in first.moved_aside] == [f"mtpanel.db.pre-restore-{stamp}-wal"]
    assert [p.name for p in second.moved_aside] == [f"mtpanel.db.pre-restore-{stamp}-1"]


async def test_the_part_file_of_a_concurrent_backup_that_appears_after_our_publish_survives(
    env: BackupEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Between our ``unlink(part)`` and the end of our cleanup another run may create the name.

    The cleanup must not remove it just because the name is the same.
    """
    part = env.backups_dir / f".hourly-{START_NAME_STAMP}.sqlite.zst.age.part"
    real_fsync_dir = backup_domain._fsync_dir

    def other_run_creates_the_part_then_sync(directory: Path) -> None:
        put(part, b"the next run is writing this")
        real_fsync_dir(directory)

    monkeypatch.setattr(backup_domain, "_fsync_dir", other_run_creates_the_part_then_sync)
    result = await create_backup(env.settings, kind="hourly", clock=env.clock)
    assert result.path.exists()
    assert part.read_bytes() == b"the next run is writing this"
