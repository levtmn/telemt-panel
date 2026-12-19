"""Backup file names, kind selection, the ``backups`` listing and recipient parsing."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pyrage import x25519
from sqlalchemy.ext.asyncio import async_sessionmaker

from mtpanel.db.engine import read_session
from mtpanel.domain import backup as backup_domain
from mtpanel.domain.backup import (
    InvalidRecipientError,
    backup_filename,
    choose_kind,
    list_backups,
    parse_backup_filename,
    parse_recipients,
)
from mtpanel.timeutil import FakeClock
from tests.unit.test_backup_support import DAY, HOUR, START, BackupEnv, make_env, plant_backup

NOW = int(START.timestamp())


@pytest.fixture
def env(tmp_path: Path, migrated_db_path: Path) -> BackupEnv:
    return make_env(tmp_path, migrated_db_path)


# --- names ------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["hourly", "daily", "pre_upgrade"])
def test_names_round_trip(kind: str) -> None:
    name = backup_filename(kind, NOW)
    assert name == f"{kind}-20261007T060000Z.sqlite.zst.age"
    assert parse_backup_filename(name) == (kind, NOW, True)
    plain = backup_filename(kind, NOW, encrypted=False)
    assert plain == f"{kind}-20261007T060000Z.sqlite.zst"
    assert parse_backup_filename(plain) == (kind, NOW, False)


def test_the_stamp_is_utc_whatever_the_local_timezone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TZ", "Europe/Moscow")
    midnight_utc = int(datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC).timestamp())
    assert backup_filename("daily", midnight_utc) == "daily-20270101T000000Z.sqlite.zst.age"


@pytest.mark.parametrize("kind", ["hostconf", "weekly", "", "HOURLY", "../hourly"])
def test_there_is_no_file_name_for_other_kinds(kind: str) -> None:
    with pytest.raises(ValueError, match="no file name scheme"):
        backup_filename(kind, NOW)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "hourly-20261007T060000Z.sqlite.zst.age.part",
        ".hourly-20261007T060000Z.sqlite.zst.age.part",
        ".hourly-20261007T060000Z.sqlite.zst.age",
        "HOURLY-20261007T060000Z.sqlite.zst.age",
        "hourly-20261007T060000.sqlite.zst.age",
        "hourly-20261007T060000Z.sqlite.zst.age\n",
        "hourly-20261007T060000Z.sqlite.zst.age.bak",
        "hourly-20261007T060000Z.tar.zst.age",
        "hostconf-20261007T060000Z.sqlite.zst.age",
        "hourly-2026１007T060000Z.sqlite.zst.age",  # a full-width digit
        "../hourly-20261007T060000Z.sqlite.zst.age",
        "sub/hourly-20261007T060000Z.sqlite.zst.age",
        "hourly-20261307T060000Z.sqlite.zst.age",  # month 13
        "hourly-20260230T060000Z.sqlite.zst.age",  # 30 February
        "hourly-20261007T250000Z.sqlite.zst.age",  # hour 25
    ],
)
def test_names_that_are_not_ours_do_not_parse(name: str) -> None:
    assert parse_backup_filename(name) is None


# --- recipients -------------------------------------------------------------------------------


def test_recipients_are_parsed_stripped_and_deduplicated() -> None:
    first = str(x25519.Identity.generate().to_public())
    second = str(x25519.Identity.generate().to_public())
    parsed = parse_recipients([first, f"  {second}\n", first])
    assert [str(r) for r in parsed] == [first, second]


def test_no_recipients_parse_to_an_empty_list() -> None:
    assert parse_recipients([]) == []


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "age1xyz",
        "age1" + "q" * 57,  # one character short
        "age1" + "q" * 59,  # one character too long
        "AGE1" + "Q" * 58,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOyWf5nDZlwUyEQ0MRFaCwYJ6ZxFfGJHsRkTUwc0kz9G x",
        "AGE-SECRET-KEY-1" + "Q" * 58,  # the private key pasted by mistake
        "age1" + "!" * 58,
    ],
)
def test_bad_recipients_are_refused_without_echoing_them(bad: str) -> None:
    good = str(x25519.Identity.generate().to_public())
    with pytest.raises(InvalidRecipientError) as excinfo:
        parse_recipients([good, bad])
    assert "[2]" in str(excinfo.value)  # the position, so the admin can find it
    if bad.strip():
        assert bad.strip() not in str(excinfo.value)


def test_a_well_formed_but_invalid_key_is_refused() -> None:
    """Right alphabet and length, wrong bech32 checksum."""
    with pytest.raises(InvalidRecipientError, match="not a valid age public key"):
        parse_recipients(["age1" + "q" * 58])


def test_a_non_string_recipient_is_refused() -> None:
    bad: Any = 12345
    with pytest.raises(InvalidRecipientError):
        parse_recipients([bad])


# --- choose_kind ------------------------------------------------------------------------------


async def test_the_first_backup_ever_is_a_daily(
    sessionmaker: async_sessionmaker[Any],
) -> None:
    assert await choose_kind(sessionmaker, clock=FakeClock(START)) == "daily"


async def test_a_second_run_on_the_same_moscow_day_is_hourly(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    plant_backup(env, kind="daily", ts=NOW - 2 * HOUR)  # 07:00 Moscow, same day as 09:00
    assert await choose_kind(sessionmaker, clock=env.clock) == "hourly"


async def test_the_next_moscow_day_starts_with_a_daily(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    plant_backup(env, kind="daily", ts=NOW)
    clock = FakeClock(START)
    clock.advance(14 * HOUR + 59 * 60)  # 20:59Z = 23:59 Moscow: still the same day
    assert await choose_kind(sessionmaker, clock=clock) == "hourly"
    clock.advance(60)  # 21:00Z = 00:00 Moscow: a new day
    assert await choose_kind(sessionmaker, clock=clock) == "daily"


async def test_the_day_is_the_moscow_day_not_the_utc_day(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    late = int(datetime(2026, 10, 7, 20, 30, tzinfo=UTC).timestamp())  # 23:30 Moscow, Oct 7
    plant_backup(env, kind="daily", ts=late)
    # 22:30Z on Oct 7 is 01:30 Moscow on Oct 8: a different Moscow day although the same UTC day
    assert await choose_kind(sessionmaker, clock=FakeClock(late + 2 * HOUR)) == "daily"


async def test_failed_and_running_dailies_do_not_count(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    plant_backup(env, kind="daily", ts=NOW - HOUR, status="failed", with_file=False)
    plant_backup(env, kind="daily", ts=NOW - HOUR, status="running", with_file=False)
    assert await choose_kind(sessionmaker, clock=env.clock) == "daily"  # retried until one is ok


async def test_hourly_and_pre_upgrade_backups_do_not_count_as_the_daily(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    plant_backup(env, kind="hourly", ts=NOW - HOUR)
    plant_backup(env, kind="pre_upgrade", ts=NOW - HOUR)
    assert await choose_kind(sessionmaker, clock=env.clock) == "daily"


async def test_an_old_daily_does_not_suppress_todays(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    plant_backup(env, kind="daily", ts=NOW - DAY)
    assert await choose_kind(sessionmaker, clock=env.clock) == "daily"


# --- list_backups -----------------------------------------------------------------------------


async def test_list_backups_is_newest_first_and_limited(
    env: BackupEnv, sessionmaker: async_sessionmaker[Any]
) -> None:
    ids = [plant_backup(env, kind="hourly", ts=NOW - i * HOUR)[0] for i in range(5)]
    async with read_session(sessionmaker) as session:
        everything = await list_backups(session)
        assert [row.id for row in everything] == ids  # planted newest first
        assert [row.id for row in await list_backups(session, limit=2)] == ids[:2]
        assert len(await list_backups(session, limit=0)) == 1  # never an empty, surprising page
        assert len(await list_backups(session, limit=-3)) == 1


async def test_list_backups_of_an_empty_table(sessionmaker: async_sessionmaker[Any]) -> None:
    async with read_session(sessionmaker) as session:
        assert await list_backups(session) == []


def test_module_exports_are_importable() -> None:
    for name in backup_domain.__all__:
        assert hasattr(backup_domain, name), name
