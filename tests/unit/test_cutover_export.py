"""``mtpanel.cutover.export_legacy``: DB -> legacy [access.*] tables + users_meta.json."""

from __future__ import annotations

import json
import tomllib
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.cutover.export_legacy import (
    LEGACY_TEMPLATES,
    ExportData,
    ExportError,
    ExportUser,
    load_export,
    render_access_toml,
    render_users_meta,
)
from mtpanel.db.engine import write_tx
from mtpanel.db.models import Notification, User
from mtpanel.importer.legacy import load_legacy
from mtpanel.timeutil import expiry_ts, parse_telemt_time
from tests.unit.test_cutover_support import SECRET, SECRET_2, SECRET_3

NOW = parse_telemt_time("2026-07-01T09:00:00Z")
FUTURE = expiry_ts(date(2026, 12, 31))
PAST = expiry_ts(date(2026, 6, 30))


def _u(name: str, secret: str = SECRET, **kw: object) -> ExportUser:
    base: dict[str, object] = {"expires_at": FUTURE, "enabled": True}
    base.update(kw)
    return ExportUser(username=name, secret=secret, **base)  # type: ignore[arg-type]


def test_access_toml_has_the_three_tables_always() -> None:
    text = render_access_toml([])
    data = tomllib.loads(text)
    assert data == {"access": {"users": {}, "user_expirations": {}, "user_enabled": {}}}


def test_access_toml_shape_matches_the_v1_panel() -> None:
    users = [
        _u("alice", SECRET),
        _u("bob", SECRET_2, enabled=False, expires_at=PAST),
        _u("carol", SECRET_3, expires_at=None),
    ]
    data = tomllib.loads(render_access_toml(users))["access"]
    assert data["users"] == {"alice": SECRET, "bob": SECRET_2, "carol": SECRET_3}
    assert data["user_expirations"] == {
        "alice": "2026-12-31T20:59:00Z",
        "bob": "2026-06-30T20:59:00Z",
    }
    assert data["user_enabled"] == {"bob": False}


def test_expiry_is_a_string_not_a_toml_datetime() -> None:
    text = render_access_toml([_u("alice")])
    assert 'alice = "2026-12-31T20:59:00Z"' in text


def test_nonstandard_expiry_is_exported_as_stored() -> None:
    text = render_access_toml([_u("alice", expires_at=parse_telemt_time("2026-05-15T09:00:00Z"))])
    assert 'alice = "2026-05-15T09:00:00Z"' in text


def test_usernames_with_dots_are_quoted() -> None:
    text = render_access_toml([_u("john.doe", SECRET), _u("a-b_c", SECRET_2)])
    assert '"john.doe" = ' in text
    assert "a-b_c = " in text
    assert set(tomllib.loads(text)["access"]["users"]) == {"john.doe", "a-b_c"}


@pytest.mark.parametrize("bad", ["", "a b", 'a"b', "a\nb", "ü", "x" * 65, "a=b"])
def test_unsafe_usernames_are_refused(bad: str) -> None:
    with pytest.raises(ExportError, match="characters"):
        render_access_toml([_u(bad)])


@pytest.mark.parametrize("bad", ["", "xyz", SECRET[:-1], SECRET + "0", "g" * 32])
def test_bad_secrets_are_refused_without_echo(bad: str) -> None:
    with pytest.raises(ExportError) as info:
        render_access_toml([_u("alice", bad)])
    assert bad not in str(info.value) or bad == ""


def test_duplicate_usernames_refused() -> None:
    with pytest.raises(ExportError, match="duplicate"):
        render_access_toml([_u("alice"), _u("alice", SECRET_2)])


def test_secret_not_in_repr() -> None:
    assert SECRET not in repr(_u("alice"))


def test_users_meta_shape_matches_v1() -> None:
    users = (
        _u("alice", email="a@example.org", notify=True, peak_ips=3, peak_at=NOW),
        _u("bob", SECRET_2, display_name="Bob B", category="friend", notes="n"),
    )
    doc = json.loads(render_users_meta(ExportData(users)))
    assert set(doc) == {"templates", "users"}
    assert doc["templates"] == LEGACY_TEMPLATES
    alice = doc["users"]["alice"]
    assert alice == {
        "email": "a@example.org",
        "notify": True,
        "sent_1day_user": None,
        "sent_1day_admin": None,
        "sent_expired_user": None,
        "sent_expired_admin": None,
        "max_active_ips": 3,
        "max_active_ips_at": "2026-07-01T09:00:00Z",
    }
    assert doc["users"]["bob"]["display_name"] == "Bob B"
    assert doc["users"]["bob"]["category"] == "friend"
    assert "max_active_ips" not in doc["users"]["bob"]
    assert doc["users"]["bob"]["email"] == ""
    assert doc["users"]["bob"]["notify"] is False


def test_users_meta_keeps_unicode_unescaped() -> None:
    text = render_users_meta(ExportData((_u("alice", notes="Привет"),)))
    assert "Привет" in text


def test_meta_never_contains_secrets() -> None:
    text = render_users_meta(ExportData((_u("alice"), _u("bob", SECRET_2))))
    assert SECRET not in text
    assert SECRET_2 not in text


# ---------------------------------------------------------------------------
# loading from the database
# ---------------------------------------------------------------------------


def _row(name: str, secret: str, **kw: object) -> User:
    base: dict[str, object] = {
        "display_name": name,
        "status": "active",
        "is_system": False,
        "notify_email": True,
        "notify_telegram": True,
        "rev": 1,
        "expiry_nonstandard": False,
        "created_at": 1,
        "updated_at": 1,
    }
    base.update(kw)
    return User(username=name, secret=secret, **base)  # type: ignore[arg-type]


async def _seed(sm: async_sessionmaker[AsyncSession], rows: list[User | Notification]) -> None:
    async with write_tx(sm) as session:
        session.add_all(rows)


def _note(user_id: int, key: str, status: str, sent_at: int | None) -> Notification:
    return Notification(
        channel="email_user",
        recipient="x",
        user_id=user_id,
        template_key="t",
        context_json="{}",
        body="b",
        dedup_key=key,
        status=status,
        not_before=0,
        created_at=1,
        sent_at=sent_at,
    )


async def test_load_export_filters_system_and_deleted(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await _seed(
        sessionmaker,
        [
            _row("alice", SECRET, expires_at=FUTURE, email="a@example.org"),
            _row("bob", SECRET_2, status="disabled", disabled_reason="admin"),
            _row("gone", SECRET_3, status="deleted", deleted_at=5),
            _row("_probe", "1" * 32, is_system=True),
        ],
    )
    async with sessionmaker() as session:
        data = await load_export(session, now=NOW)
    assert [u.username for u in data.users] == ["alice", "bob"]
    alice, bob = data.users
    assert alice.enabled
    assert not bob.enabled
    assert alice.email == "a@example.org"
    assert alice.notify
    assert alice.sent_1day is None
    assert alice.sent_expired is None


async def test_expired_users_get_the_sent_flags_so_rollback_does_not_mail_them(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await _seed(
        sessionmaker,
        [_row("old", SECRET, expires_at=PAST), _row("edge", SECRET_2, expires_at=NOW)],
    )
    async with sessionmaker() as session:
        data = await load_export(session, now=NOW)
    old, edge = data.users
    assert old.sent_1day == "2026-07-01"
    assert old.sent_expired == "2026-07-01"
    assert edge.sent_expired == "2026-07-01"  # expires_at == now counts as expired


async def test_future_user_one_second_before_expiry_is_not_flagged(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await _seed(sessionmaker, [_row("soon", SECRET, expires_at=NOW + 1)])
    async with sessionmaker() as session:
        data = await load_export(session, now=NOW)
    assert data.users[0].sent_expired is None


async def test_journal_rows_for_the_current_expiry_set_the_flags(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await _seed(sessionmaker, [_row("alice", SECRET, expires_at=FUTURE)])
    sent_at = parse_telemt_time("2026-12-30T09:00:00Z")
    await _seed(
        sessionmaker,
        [
            _note(1, f"rem:1:alice:{FUTURE}", "sent", sent_at),
            _note(1, f"exp:alice:{FUTURE}", "suppressed", None),
        ],
    )
    async with sessionmaker() as session:
        data = await load_export(session, now=NOW)
    alice = data.users[0]
    assert alice.sent_1day == "2026-12-30"
    assert alice.sent_expired == "2026-07-01"  # delivery date unknown -> the export day


@pytest.mark.parametrize("status", ["pending", "failed", "cancelled", "unknown", "sending"])
async def test_undelivered_rows_do_not_set_flags(
    sessionmaker: async_sessionmaker[AsyncSession], status: str
) -> None:
    await _seed(sessionmaker, [_row("alice", SECRET, expires_at=FUTURE)])
    await _seed(sessionmaker, [_note(1, f"rem:1:alice:{FUTURE}", status, 5)])
    async with sessionmaker() as session:
        data = await load_export(session, now=NOW)
    assert data.users[0].sent_1day is None


async def test_rows_for_an_older_expiry_do_not_count(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await _seed(sessionmaker, [_row("alice", SECRET, expires_at=FUTURE)])
    await _seed(sessionmaker, [_note(1, f"rem:1:alice:{FUTURE - 86400}", "sent", 5)])
    async with sessionmaker() as session:
        data = await load_export(session, now=NOW)
    assert data.users[0].sent_1day is None


async def test_round_trip_through_the_importer_parsers(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    await _seed(
        sessionmaker,
        [
            _row(
                "alice",
                SECRET,
                expires_at=FUTURE,
                email="a@example.org",
                legacy_peak_ips=4,
                legacy_peak_at=NOW,
                display_name="Alice A",
            ),
            _row("bob", SECRET_2, status="disabled", disabled_reason="admin", expires_at=PAST),
            _row("john.doe", SECRET_3, expires_at=None, notify_email=False),
        ],
    )
    async with sessionmaker() as session:
        data = await load_export(session, now=NOW)
    access = tmp_path / "access.toml"
    meta = tmp_path / "users_meta.json"
    access.write_text(render_access_toml(data.users), encoding="utf-8")
    meta.write_text(render_users_meta(data), encoding="utf-8")
    state = load_legacy(access, meta)
    got = {u.username: u for u in state.users}
    assert set(got) == {"alice", "bob", "john.doe"}
    assert got["alice"].secret == SECRET
    assert got["bob"].secret == SECRET_2
    assert got["john.doe"].secret == SECRET_3
    assert got["alice"].expires is not None
    assert got["alice"].expires.moment == FUTURE
    assert got["bob"].expires is not None
    assert got["bob"].expires.moment == PAST
    assert got["john.doe"].expires is None
    assert got["alice"].enabled
    assert not got["bob"].enabled
    assert got["alice"].meta is not None
    assert got["alice"].meta.email == "a@example.org"
    assert got["alice"].meta.notify is True
    assert got["alice"].meta.peak_ips == 4
    assert got["alice"].meta.peak_at == NOW
    assert got["alice"].meta.display_name == "Alice A"
    assert got["john.doe"].meta is not None
    assert got["john.doe"].meta.notify is False
    assert not state.meta_only
    assert not state.access.orphans
