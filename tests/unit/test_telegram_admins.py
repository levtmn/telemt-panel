"""Admin Telegram ids of the bot: panel list over the file list, refusals, cache, worker loop."""

# ruff: noqa: PT018

from __future__ import annotations

import json
import logging
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel import cli
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Setting
from mtpanel.domain import telegram_admins as ta
from mtpanel.domain.errors import ValidationError
from mtpanel.timeutil import FakeClock
from mtpanel.worker.admin_bot import AdminBotLoop
from tests.unit.test_admin_bot_loop import Factory, store_token
from tests.unit.test_admin_bot_support import ADMIN, ADMIN2, STRANGER, TOKEN, message
from tests.unit.test_domain_support import make_box, make_clock
from tests.unit.test_notify_cli_support import CliEnv, make_cli_env, runner

SM = async_sessionmaker[AsyncSession]
FILE = (111, 222)


@pytest.fixture
def clock() -> FakeClock:
    return make_clock()


@pytest.fixture
def box() -> SecretBox:
    return make_box()


# --- validation (pure) -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1", [1]),
        ("111 222", [111, 222]),
        ("111,222;333\n444", [111, 222, 333, 444]),
        ("  7  7  8 ", [7, 8]),  # a duplicate is dropped, the order is kept
        (str(2**63 - 1), [2**63 - 1]),
        ("1 2 3 4 5", [1, 2, 3, 4, 5]),
    ],
)
def test_parse_accepts(text: str, expected: list[int]) -> None:
    assert ta.parse_admin_ids_text(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        ",",
        "0",
        "-5",
        "12.5",
        "abc",
        "1 two",
        str(2**63),
        "1 2 3 4 5 6",
        "١٢٣",
        "1e5",
        "+7",
    ],
)
def test_parse_refuses(text: str) -> None:
    with pytest.raises(ValidationError) as exc:
        ta.parse_admin_ids_text(text)
    assert exc.value.field == "admin_ids"


@pytest.mark.parametrize("bad", [[], [0], [-1], [True], ["5"], [1.5], [2**63], [1, None]])
def test_validate_refuses(bad: list[Any]) -> None:
    with pytest.raises(ValidationError):
        ta.validate_admin_ids(bad)


def test_the_empty_list_message_explains_the_reset() -> None:
    with pytest.raises(ValidationError) as exc:
        ta.validate_admin_ids([])
    assert "Сбросить" in exc.value.message


# --- the effective list ------------------------------------------------------------------------


async def put_raw(sm: SM, value: str | None) -> None:
    async with write_tx(sm) as session:
        await session.merge(
            Setting(key=ta.ADMIN_IDS_KEY, value_json=value, value_enc=None, updated_at=1)
        )


@pytest.mark.parametrize(
    ("raw", "file", "effective", "source", "invalid"),
    [
        (None, FILE, FILE, "file", False),
        (None, (), (), "none", False),
        ("[5, 6]", FILE, (5, 6), "db", False),
        ("[5, 6]", (), (5, 6), "db", False),
        ("[]", FILE, FILE, "file", True),  # an empty stored list is ignored, never a lock-out
        ("[0]", FILE, FILE, "file", True),
        ('"abc"', FILE, FILE, "file", True),
        ('{"a": 1}', FILE, FILE, "file", True),
        ("not json", FILE, FILE, "file", True),
        ("[1,2,3,4,5,6]", FILE, FILE, "file", True),
    ],
)
async def test_db_value_over_file_value(
    sessionmaker: SM,
    raw: str | None,
    file: tuple[int, ...],
    effective: tuple[int, ...],
    source: str,
    invalid: bool,
) -> None:
    if raw is not None:
        await put_raw(sessionmaker, raw)
    async with read_session(sessionmaker) as session:
        state = await ta.load_admin_ids_state(session, file)
        assert await ta.effective_admin_ids(session, file) == effective
    assert (state.effective, state.source, state.db_invalid) == (effective, source, invalid)
    assert state.file_ids == file


async def test_set_and_reset_with_audit(sessionmaker: SM) -> None:
    async with write_tx(sessionmaker) as session:
        assert await ta.set_admin_ids(session, [5, 6], actor="admin:1", now=100) == [5, 6]
    async with write_tx(sessionmaker) as session:  # the same list again: nothing to do
        await ta.set_admin_ids(session, [5, 6], actor="admin:1", now=101)
    async with write_tx(sessionmaker) as session:
        await ta.set_admin_ids(session, [6, 7], actor="admin:1", now=102)
    async with write_tx(sessionmaker) as session:
        assert await ta.reset_admin_ids(session, actor="admin:1", now=103) is True
    async with write_tx(sessionmaker) as session:
        assert await ta.reset_admin_ids(session, actor="admin:1", now=104) is False
    async with read_session(sessionmaker) as session:
        rows = (await session.scalars(select(AuditLog).order_by(AuditLog.id))).all()
        assert (await session.get(Setting, ta.ADMIN_IDS_KEY)) is None
    assert [(r.actor, r.action, r.at) for r in rows] == [
        ("admin:1", ta.ADMIN_IDS_ACTION, t) for t in (100, 102, 103)
    ]
    assert json.loads(rows[1].diff_json or "{}") == {"from": [5, 6], "to": [6, 7]}
    assert json.loads(rows[2].diff_json or "{}") == {"from": [6, 7], "reset": True, "to": None}


async def test_setting_an_empty_list_is_refused_and_writes_nothing(sessionmaker: SM) -> None:
    with pytest.raises(ValidationError):
        async with write_tx(sessionmaker) as session:
            await ta.set_admin_ids(session, [], actor="admin:1", now=1)
    async with read_session(sessionmaker) as session:
        assert await session.get(Setting, ta.ADMIN_IDS_KEY) is None
        assert (await session.scalars(select(AuditLog))).all() == []


# --- the worker's view -------------------------------------------------------------------------


async def test_the_cache_reads_at_most_every_sixty_seconds(
    sessionmaker: SM, clock: FakeClock
) -> None:
    ids = ta.DbAdminIds(sessionmaker, clock, FILE)
    assert ids() == FILE  # before the first read: the file value
    await ids.refresh()
    assert (ids(), ids.source) == (FILE, "file")
    await put_raw(sessionmaker, "[9]")
    clock.advance(ta.CACHE_TTL_S - 1)
    await ids.refresh()
    assert ids() == FILE  # still cached
    clock.advance(1)
    await ids.refresh()
    assert (ids(), ids.source) == ((9,), "db")
    await put_raw(sessionmaker, None)
    async with write_tx(sessionmaker) as session:
        await ta.reset_admin_ids(session, actor="admin:1", now=1)
    clock.advance(ta.CACHE_TTL_S)
    await ids.refresh()
    assert (ids(), ids.source) == (FILE, "file")


async def test_a_database_error_keeps_the_file_value(
    sessionmaker: SM,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    ids = ta.DbAdminIds(sessionmaker, clock, FILE)
    await put_raw(sessionmaker, "[9]")
    await ids.refresh()
    assert ids() == (9,)

    async def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("database is locked: 111")

    monkeypatch.setattr(ta, "load_admin_ids_state", boom)
    caplog.set_level(logging.INFO, logger="mtpanel")
    clock.advance(ta.CACHE_TTL_S)
    await ids.refresh()
    assert (ids(), ids.source) == (FILE, "file")
    assert "RuntimeError" in caplog.text and "locked" not in caplog.text


async def test_the_bot_loop_follows_the_panel_list(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    ids = ta.DbAdminIds(sessionmaker, clock, ())
    factory = Factory([[], [message("/help", user=ADMIN, update_id=2)]])
    loop = AdminBotLoop(
        sessionmaker,
        clock,
        ids,
        secret_box=box,
        api_factory=factory,
        refresh_admin_ids=ids.refresh,
    )
    await loop.step()
    assert factory.tokens == []  # nobody is an admin yet: no transport, nothing polled
    async with write_tx(sessionmaker) as session:
        await ta.set_admin_ids(session, [ADMIN], actor="admin:1", now=clock.now())
    clock.advance(ta.CACHE_TTL_S)
    await loop.step()  # the list is picked up, the transport is built and primed
    await loop.step()
    (api,) = factory.apis
    assert [chat for chat, *_ in api.sent] == [ADMIN]
    # and the admin set decides who is an admin: a second id added in the panel works too
    async with write_tx(sessionmaker) as session:
        await ta.set_admin_ids(session, [ADMIN2], actor="admin:1", now=clock.now())
    clock.advance(ta.CACHE_TTL_S)
    api.script.append(
        [message("/help", user=ADMIN, update_id=3), message("/help", user=ADMIN2, update_id=4)]
    )
    await loop.step()
    assert [chat for chat, *_ in api.sent] == [ADMIN, ADMIN2]  # ADMIN was removed, ADMIN2 added


async def test_a_refresh_failure_does_not_stop_the_loop(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    async def failing() -> None:
        raise RuntimeError("x")

    loop = AdminBotLoop(
        sessionmaker, clock, lambda: (ADMIN,), secret_box=box, refresh_admin_ids=failing
    )
    assert await loop.step() is True


async def test_the_user_side_runs_even_without_admin_ids(
    sessionmaker: SM, clock: FakeClock, box: SecretBox
) -> None:
    await store_token(sessionmaker, box, TOKEN)
    factory = Factory([[], [message("/start", user=STRANGER, update_id=2)]])
    loop = AdminBotLoop(
        sessionmaker, clock, lambda: (), secret_box=box, api_factory=factory, user_side=True
    )
    await loop.step()
    await loop.step()
    (api,) = factory.apis
    assert [chat for chat, *_ in api.sent] == [STRANGER]


# --- the command line --------------------------------------------------------------------------


@pytest.fixture
def cli_env(tmp_path: Any, migrated_db_path: Any, monkeypatch: pytest.MonkeyPatch) -> CliEnv:
    return make_cli_env(tmp_path, migrated_db_path, monkeypatch)


def test_set_admins_stores_the_list_and_audits(cli_env: CliEnv) -> None:
    result = cli_env.invoke("set-admins", "111", "222,333")
    assert result.exit_code == 0, result.output
    assert "stored 3 admin id(s): 111, 222, 333" in result.output
    value = cli_env.setting(ta.ADMIN_IDS_KEY)
    assert value is not None and json.loads(value[1] or "") == [111, 222, 333]
    assert value[2] == "cli"
    assert [(a, b) for a, b, *_ in cli_env.audit()] == [("cli", ta.ADMIN_IDS_ACTION)]


@pytest.mark.parametrize(
    "args", [("0",), ("-1",), ("abc",), (str(2**63),), ("1", "2", "3", "4", "5", "6")]
)
def test_set_admins_refuses_bad_ids(cli_env: CliEnv, args: tuple[str, ...]) -> None:
    result = cli_env.invoke("set-admins", "--", *args)
    assert result.exit_code == 2
    assert cli_env.setting(ta.ADMIN_IDS_KEY) is None


def test_set_admins_needs_ids_or_reset_not_both(cli_env: CliEnv) -> None:
    assert cli_env.invoke("set-admins").exit_code == 2  # an empty list is never stored
    assert cli_env.invoke("set-admins", "5", "--reset").exit_code == 2
    assert cli_env.setting(ta.ADMIN_IDS_KEY) is None


def test_reset_returns_to_the_file_value(cli_env: CliEnv) -> None:
    cli_env.reconfigure(admin_user_ids=(777, 888))
    assert cli_env.invoke("set-admins", "5").exit_code == 0
    status = cli_env.invoke("status")
    assert "bot admins       : 5 (from the panel database; see set-admins)" in status.output
    result = cli_env.invoke("set-admins", "--reset")
    assert result.exit_code == 0 and "removed the panel's list" in result.output
    assert "777, 888 (from mtpanel.toml)" in result.output
    assert cli_env.setting(ta.ADMIN_IDS_KEY) is None
    again = cli_env.invoke("set-admins", "--reset")
    assert again.exit_code == 0 and "no list of its own" in again.output
    assert "bot admins       : 777, 888 (from mtpanel.toml)" in cli_env.invoke("status").output


def test_status_without_any_admin(cli_env: CliEnv) -> None:
    out = cli_env.invoke("status").output
    assert "bot admins       : not set" in out


def test_the_group_still_runs_as_a_whole() -> None:
    assert runner.invoke(cli.app, ["notify", "set-admins", "--help"]).exit_code == 0
