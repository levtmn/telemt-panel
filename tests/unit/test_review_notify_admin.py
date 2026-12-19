"""Review tests: secret handling, masking, contact validation and layering of notify_admin."""

from __future__ import annotations

import subprocess
import sys

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.cli_cmds import notify as cli
from mtpanel.db.engine import write_tx
from mtpanel.domain import notify_admin as na
from mtpanel.domain.errors import Conflict
from tests.unit.test_notify_admin_support import NOW, add_row, audits, fetch

Sm = async_sessionmaker[AsyncSession]


def test_the_domain_module_does_not_pull_the_cli_into_the_web_process() -> None:
    code = (
        "import sys, mtpanel.domain.notify_admin;"
        "print('typer' in sys.modules, 'mtpanel.cli_cmds.notify' in sys.modules)"
    )
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-c", code], capture_output=True, text=True
    )
    assert out.stdout.strip() == "False False", out.stderr


@settings(derandomize=True, max_examples=300)
@given(st.text(max_size=80))
def test_token_validation_agrees_with_the_cli(value: str) -> None:
    ours = (
        "bot_token"
        not in na.validate_channels_input(bot_token=value, smtp_password="", admin_contact="")
        or not value
    )
    try:
        cli.validate_bot_token(value)
        theirs = True
    except cli.InputError:
        theirs = False
    assert ours is (theirs or not value)


@settings(derandomize=True, max_examples=300)
@given(st.text(max_size=300))
def test_password_validation_agrees_with_the_cli(value: str) -> None:
    ours = "smtp_password" not in na.validate_channels_input(
        bot_token="", smtp_password=value, admin_contact=""
    )
    try:
        cli.validate_smtp_password(value)
        theirs = True
    except cli.InputError:
        theirs = False
    assert ours is (theirs or not value)


@pytest.mark.parametrize(
    "token",
    [
        "123456:" + "A" * 30,
        "123456789012345:" + "a-_" * 10 + "Z",
        "12345:" + "A" * 30,
        "123456:" + "A" * 29,
        "123456:" + "A" * 51,
        "123456:" + "A" * 29 + " ",
        "123456:" + "A" * 29 + "!",
    ],
)
def test_token_shape_boundaries(token: str) -> None:
    try:
        cli.validate_bot_token(token)
        expected = True
    except cli.InputError:
        expected = False
    errors = na.validate_channels_input(bot_token=token, smtp_password="", admin_contact="")
    assert ("bot_token" not in errors) is expected


@pytest.mark.parametrize("bad", ["a‮b", "a​b", "a\x7fb", "a\x85b".replace("\x85", "\x9f")])
def test_contact_refuses_invisible_and_control_characters(bad: str) -> None:
    errors = na.validate_channels_input(bot_token="", smtp_password="", admin_contact=bad)
    assert "admin_contact" in errors


def test_contact_collapses_ordinary_whitespace() -> None:
    assert (
        na.validate_channels_input(bot_token="", smtp_password="", admin_contact="a \t b\n") == {}
    )


@pytest.mark.parametrize(
    ("raw", "masked"),
    [
        ("550 5.1.1 <alice@example.com>: rejected", "550 5.1.1 <a***@e***.com>: rejected"),
        ("no address here", "no address here"),
        ("a@b.org and c@d.net", "a***@b***.org and c***@d***.net"),
    ],
)
async def test_addresses_inside_errors_are_masked_in_the_journal(
    sessionmaker: Sm, raw: str, masked: str
) -> None:
    row_id = await add_row(sessionmaker, channel="email_user", status="failed", last_error=raw)
    async with write_tx(sessionmaker) as s:
        detail = await na.get_detail(s, row_id)
    assert detail.row.last_error == masked


async def test_the_manual_mark_note_does_not_keep_an_address(sessionmaker: Sm) -> None:
    row_id = await add_row(
        sessionmaker,
        channel="email_user",
        status="unknown",
        last_error="bounce for bob@example.org",
    )
    async with write_tx(sessionmaker) as s:
        await na.mark_checked(s, row_id, actor="admin:1", now=NOW)
    row = await fetch(sessionmaker, row_id)
    assert row.last_error is not None
    assert "bob@example.org" not in row.last_error
    assert row.status == "unknown"


async def test_marking_checks_the_text_it_saw(sessionmaker: Sm) -> None:
    """The update also compares the error text: a concurrent edit is not overwritten."""
    row_id = await add_row(sessionmaker, channel="email_user", status="unknown", last_error="x")
    from sqlalchemy import update

    from mtpanel.db.models import Notification

    original = na._load

    async def racing(session: AsyncSession, notification_id: int):  # type: ignore[no-untyped-def]
        row = await original(session, notification_id)
        await session.execute(
            update(Notification)
            .where(Notification.id == notification_id)
            .values(last_error="changed under us")
            .execution_options(synchronize_session=False)
        )
        return row

    na._load = racing  # type: ignore[assignment]
    try:
        with pytest.raises(Conflict):
            async with write_tx(sessionmaker) as s:
                await na.mark_checked(s, row_id, actor="admin:1", now=NOW)
    finally:
        na._load = original  # type: ignore[assignment]
    assert await audits(sessionmaker, "notification.mark_checked") == []
