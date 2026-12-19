"""Host facts: parsing the uploader status, the settings helpers and the gatherer."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Backup, Notification, Setting
from mtpanel.worker import hostinfo
from mtpanel.worker.hostinfo import (
    DiskUsage,
    HostFactsStore,
    HostInfo,
    UploaderStatus,
    UploaderStatusError,
    build_host_facts,
    count_failed_notifications,
    parse_uploader_status,
    read_setting,
    read_settings_prefix,
    read_uploader_status,
    upload_enabled,
    write_setting,
)
from tests.unit.test_worker_runtime_support import T0, make_clock

# ---------------------------------------------------------------------------------------------
# parse_uploader_status
# ---------------------------------------------------------------------------------------------

GOOD = {
    "ok": True,
    "finished_at": 1_790_000_000,
    "uploaded": 1,
    "skipped": 2,
    "failed": 0,
    "error": None,
    "last_upload_at": 1_789_999_000,
    "last_object": "20261006T100000Z-hourly.tar.zst.age",
}


def test_parse_uploader_status_reads_what_upload_sh_writes() -> None:
    status = parse_uploader_status(json.dumps(GOOD))
    assert status == UploaderStatus(
        last_upload_at=1_789_999_000, ok=True, finished_at=1_790_000_000, error=None
    )


def test_parse_uploader_status_accepts_bytes_and_null_fields() -> None:
    raw = json.dumps({"ok": False, "last_upload_at": None, "error": "gcloud_failed"}).encode()
    status = parse_uploader_status(raw)
    assert status.last_upload_at is None
    assert status.ok is False
    assert status.error == "gcloud_failed"
    assert status.finished_at is None


def test_parse_uploader_status_empty_object_is_all_unknown() -> None:
    assert parse_uploader_status("{}") == UploaderStatus()


@pytest.mark.parametrize("code", ["no_bucket", "bad_bucket", "bad_header", "gcloud_failed"])
def test_known_error_codes_pass_through(code: str) -> None:
    assert parse_uploader_status(json.dumps({"error": code})).error == code


def test_unknown_error_text_is_never_copied() -> None:
    planted = "boom 00112233445566778899aabbccddeeff at /secret/path"
    status = parse_uploader_status(json.dumps({"error": planted}))
    assert status.error == "other"
    assert planted not in repr(status)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not json",
        "[]",
        '"text"',
        "null",
        "42",
        '{"last_upload_at": "1700000000"}',
        '{"last_upload_at": 1700000000.5}',
        '{"last_upload_at": true}',
        '{"last_upload_at": -1}',
        '{"last_upload_at": 253402300800}',
        '{"finished_at": "x"}',
        '{"ok": "yes"}',
        '{"ok": 1}',
        '{"error": 5}',
        '{"error": ["a"]}',
    ],
)
def test_malformed_uploader_status_is_rejected(raw: str) -> None:
    with pytest.raises(UploaderStatusError):
        parse_uploader_status(raw)


def test_epoch_bounds_are_inclusive() -> None:
    assert parse_uploader_status('{"last_upload_at": 0}').last_upload_at == 0
    top = 253_402_300_799
    assert parse_uploader_status(f'{{"last_upload_at": {top}}}').last_upload_at == top


def test_oversized_uploader_status_is_rejected() -> None:
    with pytest.raises(UploaderStatusError):
        parse_uploader_status(" " * (64 * 1024 + 1) + "{}")
    # exactly at the limit still parses
    assert parse_uploader_status(" " * (64 * 1024 - 2) + "{}") == UploaderStatus()


def test_error_messages_do_not_quote_the_file() -> None:
    planted = "SECRET-TOKEN-0011223344556677"
    with pytest.raises(UploaderStatusError) as info:
        parse_uploader_status(json.dumps({"ok": planted}))
    assert planted not in str(info.value)


# ---------------------------------------------------------------------------------------------
# read_uploader_status
# ---------------------------------------------------------------------------------------------


def test_missing_status_file_is_unknown_and_quiet(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    assert read_uploader_status(tmp_path / "last.json") is None
    assert not caplog.records


def test_valid_status_file_is_read(tmp_path: Path) -> None:
    path = tmp_path / "last.json"
    path.write_text(json.dumps(GOOD), encoding="utf-8")
    status = read_uploader_status(path)
    assert status is not None
    assert status.last_upload_at == 1_789_999_000


def test_malformed_status_file_is_logged_without_content(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    planted = "ee00112233445566778899aabbccddeeff-secret"
    path = tmp_path / "last.json"
    path.write_text("{" + planted, encoding="utf-8")
    caplog.set_level(logging.WARNING)
    assert read_uploader_status(path) is None
    assert any("malformed" in r.getMessage() for r in caplog.records)
    assert planted not in caplog.text


def test_unreadable_status_path_is_unknown(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    assert read_uploader_status(tmp_path) is None  # a directory
    assert any("cannot read" in r.getMessage() for r in caplog.records)


def test_huge_status_file_is_not_slurped(tmp_path: Path) -> None:
    path = tmp_path / "last.json"
    path.write_bytes(b" " * (1024 * 1024) + b"{}")
    assert read_uploader_status(path) is None


# ---------------------------------------------------------------------------------------------
# Pure decisions
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("setting", "bucket", "expected"),
    [
        (True, False, True),
        (False, True, False),
        (True, True, True),
        (False, False, False),
        (None, True, True),
        (None, False, False),
        ("yes", True, True),  # not a boolean: ignored
        ("yes", False, False),
        (1, False, False),
        (0, True, True),
    ],
)
def test_upload_enabled_table(setting: object, bucket: bool, expected: bool) -> None:
    assert upload_enabled(setting, bucket_configured=bucket) is expected


def test_build_host_facts_maps_every_piece() -> None:
    last = hostinfo.LastBackup(kind="daily", status="failed", finished_at=77)
    facts = build_host_facts(
        disk=DiskUsage(total=1000, free=150),
        wal_bytes=12,
        last_backup=last,
        first_ok_backup_at=5,
        uploader=UploaderStatus(last_upload_at=66),
        upload_expected=False,
        failed_notifications=3,
    )
    assert facts.disk_total_bytes == 1000
    assert facts.disk_free_bytes == 150
    assert facts.wal_bytes == 12
    assert facts.backup_upload_enabled is False
    assert facts.last_backup_uploaded_at == 66
    assert facts.backup_baseline_at == 5
    assert (facts.last_backup_status, facts.last_backup_kind) == ("failed", "daily")
    assert facts.last_backup_finished_at == 77
    assert facts.failed_notifications == 3


def test_build_host_facts_unknowns_stay_none() -> None:
    facts = build_host_facts(
        disk=None,
        wal_bytes=None,
        last_backup=None,
        first_ok_backup_at=None,
        uploader=None,
        upload_expected=True,
        failed_notifications=None,
    )
    assert facts.disk_total_bytes is None
    assert facts.disk_free_bytes is None
    assert facts.wal_bytes is None
    assert facts.last_backup_uploaded_at is None
    assert facts.last_backup_status is None
    assert facts.failed_notifications is None
    assert facts.backup_upload_enabled is True


def test_store_generation_grows_by_one_per_publish() -> None:
    store = HostFactsStore()
    assert store.latest() is None
    facts = build_host_facts(
        disk=None,
        wal_bytes=None,
        last_backup=None,
        first_ok_backup_at=None,
        uploader=None,
        upload_expected=True,
        failed_notifications=None,
    )
    first = store.publish(facts, 100)
    second = store.publish(facts, 160)
    assert (first.generation, second.generation) == (1, 2)
    assert store.latest() is second
    assert second.gathered_at == 160


# ---------------------------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------------------------


async def test_write_setting_upserts_and_read_setting_decodes(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as session:
        await write_setting(session, "x.key", {"a": [1, 2]}, now=T0)
    async with write_tx(sessionmaker) as session:
        await write_setting(session, "x.key", 7, now=T0 + 5, actor="cli")
    async with sessionmaker() as session:
        assert await read_setting(session, "x.key") == 7
        row = (
            await session.execute(
                text("select updated_at, updated_by, value_enc from settings where key='x.key'")
            )
        ).one()
    assert tuple(row) == (T0 + 5, "cli", None)


async def test_write_setting_clears_an_encrypted_value(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add(
            Setting(key="k", value_json=None, value_enc=b"blob", updated_at=1, updated_by="x")
        )
    async with write_tx(sessionmaker) as session:
        await write_setting(session, "k", True, now=2)
    async with sessionmaker() as session:
        row = await session.get(Setting, "k")
        assert row is not None
        assert row.value_enc is None
        assert row.value_json == "true"


async def test_read_setting_missing_and_invalid_json(
    sessionmaker: async_sessionmaker[AsyncSession], caplog: pytest.LogCaptureFixture
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add(
            Setting(key="bad", value_json="{oops", value_enc=None, updated_at=1, updated_by="x")
        )
        session.add(
            Setting(key="nul", value_json=None, value_enc=None, updated_at=1, updated_by="x")
        )
    caplog.set_level(logging.WARNING)
    async with sessionmaker() as session:
        assert await read_setting(session, "absent") is None
        assert await read_setting(session, "bad") is None
        assert await read_setting(session, "nul") is None
    assert any("not valid JSON" in r.getMessage() for r in caplog.records)


async def test_read_settings_prefix_treats_wildcards_literally(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as session:
        for key in ("a.one", "a.two", "ab", "a_x", "a%y", "b.one"):
            await write_setting(session, key, 1, now=T0)
    async with sessionmaker() as session:
        assert sorted(await read_settings_prefix(session, "a.")) == ["a.one", "a.two"]
        assert sorted(await read_settings_prefix(session, "a_")) == ["a_x"]
        assert sorted(await read_settings_prefix(session, "a%")) == ["a%y"]


# ---------------------------------------------------------------------------------------------
# count_failed_notifications
# ---------------------------------------------------------------------------------------------


def _note(n: int, *, status: str, claimed_at: int | None, created_at: int = 1) -> Notification:
    return Notification(
        channel="tg_admin",
        recipient="1",
        template_key="admin.alert_fired",
        context_json="{}",
        body="b",
        dedup_key=f"k{n}",
        status=status,
        not_before=1,
        created_at=created_at,
        claimed_at=claimed_at,
    )


async def test_count_failed_notifications_window_boundary_and_status(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    since = 1000
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                _note(1, status="failed", claimed_at=since),  # exactly at the boundary: counted
                _note(2, status="failed", claimed_at=since - 1),  # one second too old
                _note(3, status="failed", claimed_at=since + 500),
                _note(4, status="sent", claimed_at=since + 500),
                _note(5, status="pending", claimed_at=since + 500),
                _note(6, status="cancelled", claimed_at=since + 500),
                _note(7, status="failed", claimed_at=None, created_at=since),  # falls back
                _note(8, status="failed", claimed_at=None, created_at=since - 1),
            ]
        )
    async with sessionmaker() as session:
        assert await count_failed_notifications(session, since=since) == 3


async def test_count_failed_notifications_is_not_capped_at_fifty(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add_all([_note(n, status="failed", claimed_at=2000) for n in range(75)])
    async with sessionmaker() as session:
        assert await count_failed_notifications(session, since=0) == 75


# ---------------------------------------------------------------------------------------------
# HostInfo
# ---------------------------------------------------------------------------------------------


def _make(
    sessionmaker: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    *,
    bucket: bool = True,
    disk: Any = None,
    store: HostFactsStore | None = None,
) -> HostInfo:
    return HostInfo(
        sessionmaker,
        make_clock(),
        state_dir=tmp_path,
        db_path=tmp_path / "x.db",
        upload_status_path=tmp_path / "last.json",
        bucket_configured=bucket,
        disk_usage=disk if disk is not None else (lambda _p: DiskUsage(total=1000, free=400)),
        store=store,
    )


async def test_gather_reads_disk_wal_and_defaults(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    (tmp_path / "x.db-wal").write_bytes(b"w" * 123)
    facts = await _make(sessionmaker, tmp_path).gather()
    assert (facts.disk_total_bytes, facts.disk_free_bytes) == (1000, 400)
    assert facts.wal_bytes == 123
    assert facts.last_backup_status is None
    assert facts.last_backup_uploaded_at is None
    assert facts.failed_notifications == 0
    assert facts.backup_upload_enabled is True


async def test_missing_wal_file_is_zero_bytes(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    facts = await _make(sessionmaker, tmp_path).gather()
    assert facts.wal_bytes == 0


async def test_disk_error_makes_disk_unknown_not_fatal(
    sessionmaker: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def boom(_path: Path) -> DiskUsage:
        raise OSError("device gone")

    caplog.set_level(logging.WARNING)
    facts = await _make(sessionmaker, tmp_path, disk=boom).gather()
    assert facts.disk_total_bytes is None
    assert facts.disk_free_bytes is None
    assert facts.wal_bytes == 0
    assert any("free disk space" in r.getMessage() for r in caplog.records)


async def test_gather_takes_the_latest_finished_backup_and_first_ok(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                Backup(kind="hourly", started_at=90, finished_at=100, status="ok"),
                Backup(kind="daily", started_at=190, finished_at=200, status="failed"),
                Backup(kind="hourly", started_at=290, finished_at=None, status="running"),
                Backup(kind="hostconf", started_at=40, finished_at=50, status="ok"),
            ]
        )
    facts = await _make(sessionmaker, tmp_path).gather()
    assert facts.last_backup_status == "failed"
    assert facts.last_backup_kind == "daily"
    assert facts.last_backup_finished_at == 200
    assert facts.backup_baseline_at == 50


async def test_gather_breaks_a_finish_time_tie_by_id(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                Backup(kind="hourly", started_at=1, finished_at=100, status="failed"),
                Backup(kind="daily", started_at=1, finished_at=100, status="ok"),
            ]
        )
    facts = await _make(sessionmaker, tmp_path).gather()
    assert facts.last_backup_status == "ok"


async def test_gather_reads_the_uploader_file(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    (tmp_path / "last.json").write_text(json.dumps(GOOD), encoding="utf-8")
    facts = await _make(sessionmaker, tmp_path).gather()
    assert facts.last_backup_uploaded_at == 1_789_999_000


async def test_upload_expectation_follows_setting_then_bucket(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    no_bucket = await _make(sessionmaker, tmp_path, bucket=False).gather()
    assert no_bucket.backup_upload_enabled is False
    with_bucket = await _make(sessionmaker, tmp_path, bucket=True).gather()
    assert with_bucket.backup_upload_enabled is True
    async with write_tx(sessionmaker) as session:
        await write_setting(session, hostinfo.UPLOAD_ENABLED_KEY, True, now=T0)
    forced_on = await _make(sessionmaker, tmp_path, bucket=False).gather()
    assert forced_on.backup_upload_enabled is True
    async with write_tx(sessionmaker) as session:
        await write_setting(session, hostinfo.UPLOAD_ENABLED_KEY, False, now=T0)
    forced_off = await _make(sessionmaker, tmp_path, bucket=True).gather()
    assert forced_off.backup_upload_enabled is False


async def test_failed_notification_window_is_24_hours(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    now = T0
    async with write_tx(sessionmaker) as session:
        session.add_all(
            [
                _note(1, status="failed", claimed_at=now - 24 * 3600),  # on the boundary: counted
                _note(2, status="failed", claimed_at=now - 24 * 3600 - 1),
            ]
        )
    facts = await _make(sessionmaker, tmp_path).gather()
    assert facts.failed_notifications == 1


async def test_busy_database_keeps_disk_facts_and_blanks_database_facts(
    sessionmaker: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def locked(_sm: Any) -> Any:
        raise OperationalError("select 1", {}, Exception("database is locked"))

    monkeypatch.setattr(hostinfo, "read_session", locked)
    caplog.set_level(logging.WARNING)
    facts = await _make(sessionmaker, tmp_path, bucket=False).gather()
    assert facts.disk_free_bytes == 400
    assert facts.last_backup_status is None
    assert facts.backup_baseline_at is None
    assert facts.failed_notifications is None
    assert facts.backup_upload_enabled is False
    assert any("database busy" in r.getMessage() for r in caplog.records)


async def test_step_publishes_a_new_generation_each_time(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    store = HostFactsStore()
    info = _make(sessionmaker, tmp_path, store=store)
    first = await info.step()
    second = await info.step()
    assert (first.generation, second.generation) == (1, 2)
    assert first.gathered_at == T0
    assert info.store is store
    assert store.latest() is second


def test_system_disk_usage_reads_a_real_directory(tmp_path: Path) -> None:
    usage = hostinfo.system_disk_usage(tmp_path)
    assert usage.total > 0
    assert 0 <= usage.free <= usage.total
