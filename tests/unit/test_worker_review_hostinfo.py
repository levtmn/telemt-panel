"""Review round 1 of ``worker/hostinfo.py``: hostile ``last.json`` and a busy database."""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.worker import hostinfo
from mtpanel.worker.hostinfo import (
    DiskUsage,
    HostInfo,
    UploaderStatusError,
    parse_uploader_status,
    read_uploader_status,
    write_setting,
)
from tests.unit.test_worker_runtime_support import make_clock

GOOD = json.dumps({"ok": True, "last_upload_at": 1_789_999_000})


# ---------------------------------------------------------------------------------------------
# Parsing hostile content
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b"["
        * 60_000,  # deeper than the C scanner's recursion limit: RecursionError, not ValueError
        b'{"a":' * 12_000,
        ("[" * 30_000 + "]" * 30_000).encode(),
    ],
    ids=["open-brackets", "open-objects", "balanced-deep-array"],
)
def test_deeply_nested_json_is_a_malformed_file_not_a_crash(raw: bytes) -> None:
    assert len(raw) <= 64 * 1024
    with pytest.raises(UploaderStatusError):
        parse_uploader_status(raw)


def test_deeply_nested_status_file_is_unknown_and_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "last.json"
    path.write_bytes(b"[" * 60_000)
    caplog.set_level(logging.WARNING)
    assert read_uploader_status(path) is None
    assert any("malformed" in r.getMessage() for r in caplog.records)


def test_invalid_utf8_is_malformed(tmp_path: Path) -> None:
    path = tmp_path / "last.json"
    path.write_bytes(b'{"ok": true, "error": "\xff\xfe"}')
    assert read_uploader_status(path) is None


# ---------------------------------------------------------------------------------------------
# Hostile files: symlinks and special files
# ---------------------------------------------------------------------------------------------


def test_a_symlink_is_not_followed(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    target = tmp_path / "elsewhere.json"
    target.write_text(GOOD, encoding="utf-8")
    link = tmp_path / "last.json"
    link.symlink_to(target)
    caplog.set_level(logging.WARNING)
    assert read_uploader_status(link) is None
    assert any("cannot read" in r.getMessage() for r in caplog.records)


def test_a_symlink_to_a_secret_file_leaks_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    secret = tmp_path / "master.key"
    secret.write_text("00112233445566778899aabbccddeeff", encoding="utf-8")
    link = tmp_path / "last.json"
    link.symlink_to(secret)
    caplog.set_level(logging.DEBUG)
    assert read_uploader_status(link) is None
    assert "00112233445566778899aabbccddeeff" not in caplog.text


def test_a_dangling_symlink_is_unknown(tmp_path: Path) -> None:
    link = tmp_path / "last.json"
    link.symlink_to(tmp_path / "nowhere.json")
    assert read_uploader_status(link) is None


def test_a_fifo_does_not_block_the_reader(tmp_path: Path) -> None:
    fifo = tmp_path / "last.json"
    os.mkfifo(fifo)
    result: list[object] = []
    thread = threading.Thread(target=lambda: result.append(read_uploader_status(fifo)), daemon=True)
    thread.start()
    thread.join(timeout=5)
    try:
        assert not thread.is_alive(), "reading a FIFO blocked the hostinfo thread"
        assert result == [None]
    finally:
        if thread.is_alive():  # unblock the stuck reader so the test process can end
            fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
            os.close(fd)
            thread.join(timeout=5)


def test_a_device_file_is_not_read(tmp_path: Path) -> None:
    assert read_uploader_status(Path("/dev/zero")) is None


def test_a_regular_file_is_still_read(tmp_path: Path) -> None:
    path = tmp_path / "last.json"
    path.write_text(GOOD, encoding="utf-8")
    status = read_uploader_status(path)
    assert status is not None
    assert status.last_upload_at == 1_789_999_000


def test_the_read_is_bounded_by_the_size_limit(tmp_path: Path) -> None:
    path = tmp_path / "last.json"
    path.write_bytes(GOOD.encode() + b" " * (200 * 1024))
    assert read_uploader_status(path) is None


def test_a_file_exactly_at_the_limit_is_accepted(tmp_path: Path) -> None:
    padding = 64 * 1024 - len(GOOD)
    path = tmp_path / "last.json"
    path.write_bytes(GOOD.encode() + b" " * padding)
    assert path.stat().st_size == 64 * 1024
    status = read_uploader_status(path)
    assert status is not None
    assert status.last_upload_at == 1_789_999_000


def test_one_byte_over_the_limit_is_rejected(tmp_path: Path) -> None:
    padding = 64 * 1024 - len(GOOD) + 1
    path = tmp_path / "last.json"
    path.write_bytes(GOOD.encode() + b" " * padding)
    assert read_uploader_status(path) is None


# ---------------------------------------------------------------------------------------------
# A busy database must not flip the "uploads are expected" setting
# ---------------------------------------------------------------------------------------------


def _info(sm: async_sessionmaker[AsyncSession], tmp_path: Path, *, bucket: bool) -> HostInfo:
    return HostInfo(
        sm,
        make_clock(),
        state_dir=tmp_path,
        db_path=tmp_path / "x.db",
        upload_status_path=tmp_path / "last.json",
        bucket_configured=bucket,
        disk_usage=lambda _p: DiskUsage(total=1000, free=400),
    )


async def test_a_busy_database_keeps_the_last_known_upload_setting(
    sessionmaker: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The operator switched uploads off; a locked database must not turn the rule back on."""
    async with write_tx(sessionmaker) as session:
        await write_setting(session, hostinfo.UPLOAD_ENABLED_KEY, False, now=1)
    info = _info(sessionmaker, tmp_path, bucket=True)
    first = await info.gather()
    assert first.backup_upload_enabled is False

    def locked(_sm: Any) -> Any:
        raise OperationalError("select 1", {}, Exception("database is locked"))

    monkeypatch.setattr(hostinfo, "read_session", locked)
    second = await info.gather()
    assert second.failed_notifications is None  # the database facts are unknown...
    assert second.backup_upload_enabled is False  # ...but the operator's choice is remembered


async def test_a_busy_database_before_the_first_read_falls_back_to_the_bucket(
    sessionmaker: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def locked(_sm: Any) -> Any:
        raise OperationalError("select 1", {}, Exception("database is locked"))

    monkeypatch.setattr(hostinfo, "read_session", locked)
    assert (await _info(sessionmaker, tmp_path, bucket=True).gather()).backup_upload_enabled
    assert not (await _info(sessionmaker, tmp_path, bucket=False).gather()).backup_upload_enabled


def test_only_a_regular_file_is_read_even_if_its_content_would_parse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat as stat_module
    from types import SimpleNamespace

    path = tmp_path / "last.json"
    path.write_text(GOOD, encoding="utf-8")
    assert read_uploader_status(path) is not None  # control: the file itself is fine

    real_fstat = os.fstat

    def pretend_fifo(fd: int) -> Any:
        info = real_fstat(fd)
        return SimpleNamespace(st_mode=stat_module.S_IFIFO | 0o600, st_size=info.st_size)

    monkeypatch.setattr(hostinfo.os, "fstat", pretend_fifo)
    assert read_uploader_status(path) is None
