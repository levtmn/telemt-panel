"""Restore safe-mode flag (design 13.2): set, read, leave with the exact phrase, audit trail."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Setting
from mtpanel.domain import restore as restore_domain
from mtpanel.domain.errors import Conflict, DomainError, ValidationError
from mtpanel.domain.restore import (
    CONFIRM_PHRASE,
    SAFE_MODE_KEY,
    SafeModeInfo,
    enter_safe_mode,
    is_safe_mode,
    leave_safe_mode,
    safe_mode_info,
)
from mtpanel.timeutil import FakeClock
from tests.unit.test_backup_support import START, audit_rows, setting_value

NOW = int(START.timestamp())
TAKEN = NOW - 5400


async def _enter(session: AsyncSession, **overrides: Any) -> SafeModeInfo:
    args: dict[str, Any] = {
        "actor": "cli",
        "source": "backup:hourly-20261007T043000Z.sqlite.zst.age",
        "backup_taken_at": TAKEN,
        "now": NOW,
    }
    args.update(overrides)
    return await enter_safe_mode(session, **args)


def _settings_rows(db_path: Path) -> list[str]:
    with closing(sqlite3.connect(db_path)) as conn:
        return [r[0] for r in conn.execute("SELECT key FROM settings WHERE key LIKE 'restore.%'")]


# --- the flag is off until a restore sets it -----------------------------------------------------


async def test_safe_mode_is_off_by_default(session: AsyncSession) -> None:
    assert await is_safe_mode(session) is False
    assert await safe_mode_info(session) is None


def test_the_flag_has_a_stable_key_and_phrase() -> None:
    assert SAFE_MODE_KEY == "restore.safe_mode"
    assert CONFIRM_PHRASE == "I UNDERSTAND"
    assert {"enter_safe_mode", "is_safe_mode", "leave_safe_mode", "safe_mode_info"} <= set(
        restore_domain.__all__
    )


# --- enter ---------------------------------------------------------------------------------------


async def test_enter_sets_the_flag_and_records_an_audit_row(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        info = await _enter(session)

    assert info == SafeModeInfo(
        entered_at=NOW,
        source="backup:hourly-20261007T043000Z.sqlite.zst.age",
        backup_taken_at=TAKEN,
    )
    async with read_session(sessionmaker) as session:
        assert await is_safe_mode(session) is True
        assert await safe_mode_info(session) == info
        row = (
            await session.execute(select(Setting).where(Setting.key == SAFE_MODE_KEY))
        ).scalar_one()
    assert row.value_enc is None
    assert row.updated_at == NOW
    assert row.updated_by == "cli"
    assert json.loads(row.value_json or "") == {
        "entered_at": NOW,
        "source": "backup:hourly-20261007T043000Z.sqlite.zst.age",
        "backup_taken_at": TAKEN,
    }

    [entry] = audit_rows(migrated_db_path, "restore.safe_mode.enter")
    assert entry["actor"] == "cli"
    assert entry["at"] == NOW
    assert "безопасный режим" in entry["summary"].lower()
    diff = json.loads(entry["diff_json"])
    assert diff["source"] == info.source
    assert diff["backup_taken_at"] == TAKEN
    assert diff["was_already_set"] is False


async def test_enter_without_a_known_backup_time_stores_null(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        info = await _enter(session, backup_taken_at=None)
    assert info.backup_taken_at is None
    assert (
        json.loads(setting_value(migrated_db_path, SAFE_MODE_KEY) or "")["backup_taken_at"] is None
    )


async def test_entering_again_replaces_the_flag_and_notes_it_in_the_audit(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        await _enter(session)
    async with write_tx(sessionmaker) as session:
        second = await _enter(
            session, source="backup:daily-20261008T000000Z.sqlite.zst.age", now=NOW + 60
        )

    assert _settings_rows(migrated_db_path) == [SAFE_MODE_KEY]  # one row, not two
    async with read_session(sessionmaker) as session:
        assert await safe_mode_info(session) == second
    assert second.entered_at == NOW + 60
    first_audit, second_audit = audit_rows(migrated_db_path, "restore.safe_mode.enter")
    assert json.loads(first_audit["diff_json"])["was_already_set"] is False
    assert json.loads(second_audit["diff_json"])["was_already_set"] is True


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"source": ""}, "source"),
        ({"source": "   "}, "source"),
        ({"source": "x" * 301}, "source"),
        ({"source": "back\nup"}, "source"),
        ({"source": "‮backup"}, "source"),
        ({"source": None}, "source"),
        ({"source": 5}, "source"),
        ({"now": -1}, "now"),
        ({"now": True}, "now"),
        ({"now": 1.5}, "now"),
        ({"now": "123"}, "now"),
        ({"now": 253_402_300_800}, "now"),
        ({"backup_taken_at": -1}, "backup_taken_at"),
        ({"backup_taken_at": False}, "backup_taken_at"),
        ({"backup_taken_at": "yesterday"}, "backup_taken_at"),
    ],
)
async def test_enter_validates_its_input_and_writes_nothing(
    sessionmaker: async_sessionmaker[AsyncSession],
    migrated_db_path: Path,
    overrides: dict[str, Any],
    field: str,
) -> None:
    with pytest.raises(ValidationError) as excinfo:
        async with write_tx(sessionmaker) as session:
            await _enter(session, **overrides)
    assert excinfo.value.field == field
    assert _settings_rows(migrated_db_path) == []
    assert audit_rows(migrated_db_path, "restore.safe_mode.enter") == []


async def test_a_source_of_exactly_the_maximum_length_is_accepted(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as session:
        info = await _enter(session, source="s" * 300)
    assert len(info.source) == 300


async def test_the_source_is_stripped_and_normalised(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as session:
        info = await _enter(session, source="  backup:x́  ")
    assert info.source == "backup:x́".replace("x́", "x́")
    assert info.source == info.source.strip()


# --- the domain function never commits -----------------------------------------------------------


async def test_enter_does_not_commit_on_its_own(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async with sessionmaker() as session, session.begin():
        await _enter(session)
        assert await is_safe_mode(session) is True  # visible inside the caller's transaction
        await session.rollback()
    assert _settings_rows(migrated_db_path) == []
    assert audit_rows(migrated_db_path, "restore.safe_mode.enter") == []


async def test_an_error_after_enter_rolls_the_flag_back(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async def enter_then_fail() -> None:
        async with write_tx(sessionmaker) as session:
            await _enter(session)
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await enter_then_fail()
    assert _settings_rows(migrated_db_path) == []
    assert audit_rows(migrated_db_path) == []


async def test_leave_does_not_commit_on_its_own(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        await _enter(session)

    async def leave_then_fail() -> None:
        async with write_tx(sessionmaker) as session:
            await leave_safe_mode(session, actor="cli", confirm_phrase=CONFIRM_PHRASE, now=NOW)
            raise RuntimeError("abort")

    with pytest.raises(RuntimeError, match="abort"):
        await leave_then_fail()
    assert _settings_rows(migrated_db_path) == [SAFE_MODE_KEY]  # still set
    assert audit_rows(migrated_db_path, "restore.safe_mode.leave") == []


# --- leave ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "phrase",
    [
        "",
        "i understand",
        "I understand",
        "I UNDERSTAND ",
        " I UNDERSTAND",
        "I  UNDERSTAND",
        "I UNDERSTAND\n",
        "yes",
        "I UNDERSTAND.",
        "I UNDERSTAND",
        None,
        1,
        ["I UNDERSTAND"],
    ],
)
async def test_leaving_needs_the_exact_phrase(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path, phrase: Any
) -> None:
    async with write_tx(sessionmaker) as session:
        await _enter(session)

    with pytest.raises(ValidationError) as excinfo:
        async with write_tx(sessionmaker) as session:
            await leave_safe_mode(session, actor="cli", confirm_phrase=phrase, now=NOW + 1)

    assert excinfo.value.field == "confirm_phrase"
    assert CONFIRM_PHRASE in excinfo.value.message  # tells the operator what to type
    async with read_session(sessionmaker) as session:
        assert await is_safe_mode(session) is True
    assert audit_rows(migrated_db_path, "restore.safe_mode.leave") == []


async def test_leaving_with_the_phrase_clears_the_flag_and_audits_it(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        entered = await _enter(session)
    async with write_tx(sessionmaker) as session:
        left = await leave_safe_mode(
            session, actor="admin:1", confirm_phrase=CONFIRM_PHRASE, now=NOW + 3600
        )

    assert left == entered  # returns what was cleared
    async with read_session(sessionmaker) as session:
        assert await is_safe_mode(session) is False
        assert await safe_mode_info(session) is None
    assert _settings_rows(migrated_db_path) == []
    [entry] = audit_rows(migrated_db_path, "restore.safe_mode.leave")
    assert entry["actor"] == "admin:1"
    assert entry["at"] == NOW + 3600
    diff = json.loads(entry["diff_json"])
    assert diff["entered_at"] == NOW
    assert diff["source"] == entered.source
    assert diff["backup_taken_at"] == TAKEN
    # the history survives in the audit log: both events are there
    assert len(audit_rows(migrated_db_path, "restore.safe_mode.enter")) == 1


async def test_leave_takes_its_time_from_an_injected_clock(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        await _enter(session)
    async with write_tx(sessionmaker) as session:
        await leave_safe_mode(
            session, actor="cli", confirm_phrase=CONFIRM_PHRASE, clock=FakeClock(NOW + 99)
        )
    [entry] = audit_rows(migrated_db_path, "restore.safe_mode.leave")
    assert entry["at"] == NOW + 99


async def test_leaving_when_the_flag_is_off_is_a_conflict(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    with pytest.raises(Conflict) as excinfo:
        async with write_tx(sessionmaker) as session:
            await leave_safe_mode(session, actor="cli", confirm_phrase=CONFIRM_PHRASE, now=NOW)
    assert isinstance(excinfo.value, DomainError)
    assert audit_rows(migrated_db_path, "restore.safe_mode.leave") == []


async def test_a_wrong_phrase_is_reported_before_the_missing_flag(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    with pytest.raises(ValidationError):
        async with write_tx(sessionmaker) as session:
            await leave_safe_mode(session, actor="cli", confirm_phrase="nope", now=NOW)


async def test_the_flag_can_be_set_and_left_repeatedly(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    for cycle in range(3):
        async with write_tx(sessionmaker) as session:
            await _enter(session, now=NOW + cycle * 10)
        async with write_tx(sessionmaker) as session:
            await leave_safe_mode(
                session, actor="cli", confirm_phrase=CONFIRM_PHRASE, now=NOW + cycle * 10 + 5
            )
    assert len(audit_rows(migrated_db_path, "restore.safe_mode.enter")) == 3
    assert len(audit_rows(migrated_db_path, "restore.safe_mode.leave")) == 3
    async with read_session(sessionmaker) as session:
        assert await is_safe_mode(session) is False


# --- fail safe: a damaged flag must never switch the protection off ------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "not json",
        "[]",
        "123",
        "null",
        '"text"',
        "{}",
        '{"entered_at": "x", "source": 5, "backup_taken_at": "y"}',
        '{"entered_at": true, "source": "", "backup_taken_at": true}',
    ],
)
async def test_a_damaged_flag_row_still_means_safe_mode_is_on(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path, raw: str | None
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add(Setting(key=SAFE_MODE_KEY, value_json=raw, updated_at=1, updated_by="test"))

    async with read_session(sessionmaker) as session:
        assert await is_safe_mode(session) is True
        info = await safe_mode_info(session)
    assert info == SafeModeInfo(entered_at=0, source="unknown", backup_taken_at=None)

    # and it can still be left properly
    async with write_tx(sessionmaker) as session:
        await leave_safe_mode(session, actor="cli", confirm_phrase=CONFIRM_PHRASE, now=NOW)
    async with read_session(sessionmaker) as session:
        assert await is_safe_mode(session) is False


async def test_a_partly_valid_flag_row_keeps_what_it_can(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    raw = json.dumps({"entered_at": 42, "source": "backup:x", "backup_taken_at": "bad"})
    async with write_tx(sessionmaker) as session:
        session.add(Setting(key=SAFE_MODE_KEY, value_json=raw, updated_at=1, updated_by="test"))
    async with read_session(sessionmaker) as session:
        info = await safe_mode_info(session)
    assert info == SafeModeInfo(entered_at=42, source="backup:x", backup_taken_at=None)


async def test_entering_over_a_damaged_row_repairs_it(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add(Setting(key=SAFE_MODE_KEY, value_json="garbage", updated_at=1, updated_by="x"))
    async with write_tx(sessionmaker) as session:
        info = await _enter(session)
    async with read_session(sessionmaker) as session:
        assert await safe_mode_info(session) == info
    assert _settings_rows(migrated_db_path) == [SAFE_MODE_KEY]


async def test_other_settings_do_not_enable_safe_mode(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add(Setting(key="restore.safe_mode.old", value_json="{}", updated_at=1))
        session.add(Setting(key="restore.pending", value_json="true", updated_at=1))
    async with read_session(sessionmaker) as session:
        assert await is_safe_mode(session) is False


# --- the audit trail never carries secrets ------------------------------------------------------


async def test_audit_rows_mask_secret_looking_text_in_the_source(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    secret = "00112233445566778899aabbccddeeff"
    async with write_tx(sessionmaker) as session:
        await _enter(session, source=f"backup:token={secret}")
    [entry] = audit_rows(migrated_db_path, "restore.safe_mode.enter")
    assert secret not in (entry["diff_json"] or "")
    assert secret not in (entry["summary"] or "")


async def test_every_mutation_writes_exactly_one_audit_row(
    sessionmaker: async_sessionmaker[AsyncSession], migrated_db_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        await _enter(session)
    async with write_tx(sessionmaker) as session:
        await leave_safe_mode(session, actor="cli", confirm_phrase=CONFIRM_PHRASE, now=NOW)
    async with read_session(sessionmaker) as session:
        actions = (await session.execute(select(AuditLog.action).order_by(AuditLog.id))).scalars()
        assert list(actions) == ["restore.safe_mode.enter", "restore.safe_mode.leave"]
