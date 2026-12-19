"""``record_release`` against a real migrated SQLite database, and fetch + record end to end."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models.nodes import TelemtRelease
from mtpanel.telemt.releases import ReleaseHashChanged, ReleaseLock, record_release, sha256_file
from tests.unit.test_releases_support import (
    ARCH,
    ASSET,
    BIN,
    VERSION,
    FakeGithub,
    fetcher,
    good_tar,
    lock_for,
    sha,
)

TAR_SHA = "a" * 64
BIN_SHA = "b" * 64


async def _record(session: AsyncSession, **over: object) -> TelemtRelease:
    args: dict[str, Any] = {
        "version": VERSION,
        "asset": ASSET,
        "tar_sha256": TAR_SHA,
        "bin_sha256": BIN_SHA,
        "size_bytes": 1234,
        "local_path": "/var/lib/mtpanel/releases/telemt",
        "in_repo_lock": True,
        "now": 1_000,
    }
    args.update(over)
    return await record_release(session, **args)


async def _count(session: AsyncSession) -> int:
    return (await session.execute(select(func.count()).select_from(TelemtRelease))).scalar_one()


async def test_first_record_inserts_the_row(session: AsyncSession) -> None:
    row = await _record(session)
    assert (row.version, row.asset) == (VERSION, ASSET)
    assert row.tar_sha256 == TAR_SHA
    assert row.bin_sha256 == BIN_SHA
    assert row.size_bytes == 1234
    assert row.local_path == "/var/lib/mtpanel/releases/telemt"
    assert row.in_repo_lock is True
    assert row.downloaded_at == 1_000
    assert await _count(session) == 1


async def test_same_hashes_again_is_idempotent(session: AsyncSession) -> None:
    first = await _record(session)
    again = await _record(session, now=5_000, local_path="/elsewhere", size_bytes=1)
    assert again is first
    assert again.downloaded_at == 1_000  # the first download time is kept
    assert again.local_path == "/var/lib/mtpanel/releases/telemt"
    assert again.size_bytes == 1234
    assert await _count(session) == 1


async def test_a_different_tar_hash_is_refused(session: AsyncSession) -> None:
    await _record(session)
    with pytest.raises(ReleaseHashChanged) as exc:
        await _record(session, tar_sha256="c" * 64)
    assert exc.value.version == VERSION
    assert exc.value.asset == ASSET
    assert exc.value.old_sha == TAR_SHA
    assert exc.value.new_sha == "c" * 64
    assert TAR_SHA in str(exc.value)
    assert "c" * 64 in str(exc.value)
    row = await session.get(TelemtRelease, (VERSION, ASSET))
    assert row is not None
    assert row.tar_sha256 == TAR_SHA  # nothing changed


async def test_a_different_binary_hash_is_refused(session: AsyncSession) -> None:
    await _record(session)
    with pytest.raises(ReleaseHashChanged) as exc:
        await _record(session, bin_sha256="d" * 64)
    assert exc.value.old_sha == BIN_SHA
    assert exc.value.new_sha == "d" * 64
    row = await session.get(TelemtRelease, (VERSION, ASSET))
    assert row is not None
    assert row.bin_sha256 == BIN_SHA


async def test_other_asset_or_version_is_a_separate_row(session: AsyncSession) -> None:
    await _record(session)
    await _record(session, asset="telemt-aarch64-linux-musl.tar.gz", tar_sha256="e" * 64)
    await _record(session, version="3.5.12", tar_sha256="f" * 64)
    assert await _count(session) == 3


async def test_lock_flag_only_goes_up(session: AsyncSession) -> None:
    await _record(session, in_repo_lock=False)
    row = await _record(session, in_repo_lock=False)
    assert row.in_repo_lock is False
    row = await _record(session, in_repo_lock=True)
    assert row.in_repo_lock is True
    row = await _record(session, in_repo_lock=False)
    assert row.in_repo_lock is True


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", "1.0;rm -rf /"),
        ("version", "1.2"),
        ("asset", "telemt-mips-linux-musl.tar.gz"),
        ("tar_sha256", "A" * 64),
        ("tar_sha256", "a" * 63),
        ("bin_sha256", "g" * 64),
        ("bin_sha256", ""),
    ],
)
async def test_invalid_values_are_refused(session: AsyncSession, field: str, value: str) -> None:
    with pytest.raises(ValueError, match=r"version|asset|sha256"):
        await _record(session, **{field: value})
    assert await _count(session) == 0


async def test_record_never_commits(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with sessionmaker() as s:
        await _record(s)
        assert await _count(s) == 1
        await s.rollback()
        assert await _count(s) == 0
    async with write_tx(sessionmaker) as s:
        await _record(s)
    async with sessionmaker() as s:
        assert await _count(s) == 1


async def test_fetch_then_record_end_to_end(
    session: AsyncSession, tmp_path: Path, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    archive = good_tar()
    site = FakeGithub()
    site.serve_release(archive)
    got = await fetcher(site, tmp_path / "rel", lock_for(archive)).fetch(VERSION, ARCH)
    row = await record_release(
        session,
        version=got.version,
        asset=got.asset,
        tar_sha256=got.tar_sha256,
        bin_sha256=got.bin_sha256,
        size_bytes=got.size_bytes,
        local_path=str(got.local_path),
        in_repo_lock=got.in_repo_lock,
        now=42,
    )
    assert row.tar_sha256 == sha(archive)
    assert row.bin_sha256 == sha(BIN)
    assert sha256_file(Path(row.local_path)) == sha(BIN)
    assert row.in_repo_lock is True

    # the release is re-published upstream with other content: the second fetch is refused at
    # the lock check, and an unlisted re-publication is refused at the database
    swapped = good_tar(b"swapped binary")
    site2 = FakeGithub()
    site2.serve_release(swapped)
    again = await fetcher(site2, tmp_path / "rel", ReleaseLock({})).fetch(
        VERSION, ARCH, confirm_unlisted=sha(swapped)
    )
    with pytest.raises(ReleaseHashChanged):
        await record_release(
            session,
            version=again.version,
            asset=again.asset,
            tar_sha256=again.tar_sha256,
            bin_sha256=again.bin_sha256,
            size_bytes=again.size_bytes,
            local_path=str(again.local_path),
            in_repo_lock=again.in_repo_lock,
            now=43,
        )
    kept = await session.get(TelemtRelease, (VERSION, ASSET))
    assert kept is not None
    assert kept.tar_sha256 == sha(archive)
    # the first binary was not overwritten by the second download
    assert sha256_file(Path(kept.local_path)) == sha(BIN)
    assert again.local_path != got.local_path
