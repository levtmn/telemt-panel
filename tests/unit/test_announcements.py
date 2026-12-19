"""Announcements (release 2026-11-19, item 4): recipients, dedup, masking, links at send time."""

# ruff: noqa: PT018

from __future__ import annotations

import json
import secrets
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import RateLimiter
from mtpanel.channels.email import EmailChannel
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Announcement, AuditLog, Node, Notification, Plan, User
from mtpanel.domain import announcements as ann
from mtpanel.domain import outbox
from mtpanel.domain import user_notices as un
from mtpanel.domain.errors import DomainError
from mtpanel.domain.notify_config import TemplateInvalid
from tests.unit.test_domain_support import make_plan, make_user
from tests.unit.test_outbox_support import ADMIN, FakeChannel
from tests.unit.test_welcome_message import NOW, SECRET, at, rows, seed

SM = async_sessionmaker[AsyncSession]
SUBJECT = "Новые адреса"
BODY = (
    "Здравствуйте, {{ name }}! До {{ expires_human }}.\n"
    "{% for link in links %}{{ loop.index }}. {{ link.https_url }}\n{% endfor %}\n{{ bot_link }}"
)


async def add_user(
    sm: SM,
    name: str,
    *,
    email: str | None = None,
    expires: date | None = date(2026, 12, 31),
    telegram: int | None = None,
    state: str | None = "started",
    notify_email: bool = True,
    notify_telegram: bool = True,
    status: str = "active",
    system: bool = False,
    secret: str | None = None,
) -> int:
    async with write_tx(sm) as session:
        plan = (await session.scalars(select(Plan))).first() or await make_plan(session)
        user = await make_user(
            session,
            plan,
            name,
            expires_on=expires,
            email=email,
            secret=secret or secrets.token_hex(16),
        )
        user.notify_email = notify_email
        user.notify_telegram = notify_telegram
        user.status = status
        user.is_system = system
        if telegram is not None:
            user.telegram_user_id = telegram
            user.telegram_state = state
        return user.id


async def audience(sm: SM, **kw: bool) -> ann.Audience:
    async with read_session(sm) as session:
        return await ann.select_audience(
            session,
            now=NOW,
            include_expired=kw.get("include_expired", False),
            include_telegram=kw.get("include_telegram", False),
        )


async def send(sm: SM, *, token: str | None = None, now: int = NOW, **kw: object) -> ann.SendResult:
    params: dict[str, object] = {
        "subject": SUBJECT,
        "body": BODY,
        "include_expired": False,
        "include_telegram": False,
        "expected_total": None,
        "actor": "cli",
    }
    params.update(kw)
    async with write_tx(sm) as session:
        return await ann.send_announcement(
            session,
            token=token or secrets.token_hex(8),
            now=now,
            **params,  # type: ignore[arg-type]
        )


def ids(recipients: list[ann.Recipient]) -> list[int]:
    return [r.user_id for r in recipients]


@pytest.fixture
async def world(sessionmaker: SM) -> dict[str, int]:
    """ivan (seeded, e-mail, valid) plus a matrix of other users."""
    base = await seed(sessionmaker)
    out = {"ivan": base.user_id}
    out["valid"] = await add_user(sessionmaker, "valid", email="v@example.com")
    out["forever"] = await add_user(sessionmaker, "forever", email="f@example.com", expires=None)
    out["expired"] = await add_user(
        sessionmaker, "expired", email="e@example.com", expires=date(2026, 9, 1)
    )
    out["noemail"] = await add_user(sessionmaker, "noemail", email=None)
    out["emailoff"] = await add_user(
        sessionmaker, "emailoff", email="o@example.com", notify_email=False
    )
    out["disabled"] = await add_user(
        sessionmaker, "disabled", email="d@example.com", status="disabled"
    )
    out["system"] = await add_user(sessionmaker, "system", email="s@example.com", system=True)
    out["both"] = await add_user(sessionmaker, "both", email="b@example.com", telegram=101)
    out["tgonly"] = await add_user(sessionmaker, "tgonly", email=None, telegram=102, state="linked")
    out["tgoff"] = await add_user(
        sessionmaker, "tgoff", email="t@example.com", telegram=103, notify_telegram=False
    )
    out["tgblocked"] = await add_user(
        sessionmaker, "tgblocked", email="tb@example.com", telegram=104, state="blocked"
    )
    out["tgexpired"] = await add_user(
        sessionmaker, "tgexpired", email=None, telegram=105, expires=date(2026, 9, 1)
    )
    return out


# --- recipient selection matrix ----------------------------------------------------------------


async def test_default_audience_is_active_valid_users_with_an_email(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    result = await audience(sessionmaker)
    expected = {"ivan", "valid", "forever", "both", "tgoff", "tgblocked"}
    assert set(ids(result.email)) == {world[n] for n in expected}
    assert result.telegram == []
    assert [r.address for r in result.email if r.user_id == world["valid"]] == ["v@example.com"]


async def test_include_expired_adds_the_expired_active_users(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    result = await audience(sessionmaker, include_expired=True)
    assert world["expired"] in ids(result.email)
    assert world["disabled"] not in ids(result.email) and world["system"] not in ids(result.email)
    assert world["noemail"] not in ids(result.email) and world["emailoff"] not in ids(result.email)


async def test_telegram_option_adds_linked_users_and_keeps_the_email_copy(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    result = await audience(sessionmaker, include_telegram=True)
    assert set(ids(result.telegram)) == {world["both"], world["tgonly"]}
    assert world["both"] in ids(result.email)  # plus the e-mail
    assert world["tgonly"] not in ids(result.email)
    assert world["tgoff"] not in ids(result.telegram)  # notify_telegram off
    assert world["tgblocked"] not in ids(result.telegram)  # blocked account
    assert world["tgexpired"] not in ids(result.telegram)  # expired, option off
    both = audience(sessionmaker, include_telegram=True, include_expired=True)
    assert world["tgexpired"] in ids((await both).telegram)


async def test_system_users_are_never_selected(sessionmaker: SM, world: dict[str, int]) -> None:
    async with write_tx(sessionmaker) as session:
        await session.execute(
            update(User)
            .where(User.id == world["system"])
            .values(telegram_user_id=999, telegram_state="started")
        )
    result = await audience(sessionmaker, include_expired=True, include_telegram=True)
    assert world["system"] not in ids(result.email) + ids(result.telegram)


# --- sending ------------------------------------------------------------------------------------


async def test_send_queues_one_row_per_user_and_channel_with_the_dedup_key(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    result = await send(sessionmaker, include_telegram=True)
    assert (result.emails, result.telegrams) == (6, 2)
    notes = await rows(sessionmaker)
    assert len(notes) == 8
    for row in notes:
        assert row.template_key == "user.announcement" and row.status == "pending"
        assert row.dedup_key == f"announce:{result.announcement_id}:{row.user_id}:{row.channel}"
        assert row.include_links and row.priority == ann.ANNOUNCE_PRIORITY
    assert sorted(r.channel for r in notes).count("tg_user") == 2
    async with read_session(sessionmaker) as session:
        record = await session.get_one(Announcement, result.announcement_id)
        audit = (
            await session.scalars(select(AuditLog).where(AuditLog.action == "announcement.send"))
        ).one()
    assert (record.email_count, record.telegram_count) == (6, 2) and record.subject == SUBJECT
    assert audit.summary == "Рассылка: 6 писем, 2 в Telegram"


async def test_a_second_submit_with_the_same_token_sends_nothing_more(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    first = await send(sessionmaker, token="same-token")
    second = await send(sessionmaker, token="same-token")
    assert second.already_sent and second.announcement_id == first.announcement_id
    assert (second.emails, second.telegrams) == (first.emails, first.telegrams)
    async with read_session(sessionmaker) as session:
        assert await session.scalar(select(func.count()).select_from(Notification)) == first.emails
        assert await session.scalar(select(func.count()).select_from(Announcement)) == 1
        audits = await session.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == "announcement.send")
        )
    assert audits == 1


async def test_the_stored_row_is_masked_and_the_links_are_rendered_at_send_time(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    await send(sessionmaker)
    for row in await rows(sessionmaker):
        assert SECRET not in row.body and SECRET not in row.context_json
        assert "tg://" not in row.body and outbox.MASKED_LINK in row.body
        assert json.loads(row.context_json)["announcement_id"]
        assert "secret=" not in row.body
    channel = FakeChannel()
    report = await outbox.run_sender_once(
        sessionmaker,
        {"email_user": channel},
        NOW + 12 * 3600,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
        limit=100,
    )
    assert report.sent == 6
    ivan = next(m for m in channel.sent if m.recipient == "ivan@example.com")
    assert f"secret=ee{SECRET}" in ivan.body and ivan.body.count("https://t.me/proxy?") == 2
    assert ivan.subject == SUBJECT
    assert outbox.MASKED_LINK not in ivan.body
    # the shared stored rows are still masked after the send
    for row in await rows(sessionmaker):
        assert SECRET not in row.body


async def test_the_admin_text_is_used_not_the_default_template(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    await send(
        sessionmaker,
        subject="Мой заголовок",
        body="Привет, {{ name }}! {% for l in links %}{{ l.url }} {% endfor %}",
    )
    channel = FakeChannel()
    await outbox.run_sender_once(
        sessionmaker,
        {"email_user": channel},
        NOW + 12 * 3600,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
        limit=100,
    )
    assert {m.subject for m in channel.sent} == {"Мой заголовок"}
    assert all(m.body.startswith("Привет, ") for m in channel.sent)


async def test_telegram_copy_has_no_subject_and_a_failed_one_has_no_email_fallback(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    await send(sessionmaker, include_telegram=True)
    mail, bot = FakeChannel(), FakeChannel()
    await outbox.run_sender_once(
        sessionmaker,
        {"email_user": mail, "tg_user": bot},
        NOW + 12 * 3600,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
        limit=100,
    )
    assert len(bot.sent) == 2 and all(m.subject is None for m in bot.sent)
    assert {m.recipient for m in bot.sent} == {"101", "102"}


async def test_quiet_hours_defer_the_rows_to_the_morning(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    night = at(2026, 10, 7, 23, 30)
    await send(sessionmaker, now=night)
    expected = un.defer_quiet(night)
    assert expected == at(2026, 10, 8, 9, 0)
    assert {row.not_before for row in await rows(sessionmaker)} == {expected}
    channel = FakeChannel()
    during = await outbox.run_sender_once(
        sessionmaker,
        {"email_user": channel},
        night + 60,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
        limit=100,
    )
    assert during.claimed == 0 and channel.sent == []
    later = await outbox.run_sender_once(
        sessionmaker,
        {"email_user": channel},
        expected,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
        limit=100,
    )
    assert later.sent == 6


async def test_the_email_rate_limiter_is_used_for_every_message(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    await send(sessionmaker)
    waits: list[float] = []
    clock = {"t": 0.0}

    async def sleep(seconds: float) -> None:
        waits.append(seconds)
        clock["t"] += seconds

    sent: list[str] = []

    class _Smtp:
        host, port, username, from_addr = "smtp.example.com", 587, "u", "from@example.com"
        starttls, ssl, tls = True, False, False
        security = "starttls"
        admin_to: tuple[str, ...] = ()
        from_name = "x"

    limiter = RateLimiter(1, 2.0, monotonic=lambda: clock["t"], sleep=sleep)

    class _Counting(EmailChannel):
        async def send(self, message):  # type: ignore[no-untyped-def]
            await self._limiter.acquire()
            sent.append(message.recipient)
            return "id"

    channel = _Counting(_Smtp(), None, limiter=limiter)  # type: ignore[arg-type]
    report = await outbox.run_sender_once(
        sessionmaker,
        {"email_user": channel},
        NOW + 12 * 3600,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
        limit=100,
    )
    assert report.sent == 6 and len(sent) == 6
    assert len(waits) == 5 and all(abs(w - 2.0) < 1e-6 for w in waits)


# --- gates and validation -----------------------------------------------------------------------


async def test_the_observe_gate_blocks_the_send(sessionmaker: SM, world: dict[str, int]) -> None:
    async with write_tx(sessionmaker) as session:
        await session.execute(update(Node).values(mode="observe"))
    with pytest.raises(DomainError, match="наблюдает"):
        await send(sessionmaker)
    assert await rows(sessionmaker) == []


async def test_a_stale_count_is_refused_and_the_right_one_goes_through(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    with pytest.raises(ann.StaleAudience) as info:
        await send(sessionmaker, expected_total=3)
    assert info.value.actual == 6
    assert await rows(sessionmaker) == []
    result = await send(sessionmaker, expected_total=6)
    assert result.emails == 6


@pytest.mark.parametrize(
    ("subject", "body"),
    [
        ("", BODY),
        (SUBJECT, ""),
        (SUBJECT, "{{ nonexistent }}"),
        (SUBJECT, "{{ ''.__class__ }}"),
        (SUBJECT, "ключ " + "a" * 40),
        (
            SUBJECT,
            "{% for a in links %}{% for b in links %}{% for c in links %}x"
            "{% endfor %}{% endfor %}{% endfor %}",
        ),
    ],
)
async def test_the_text_is_validated_like_a_template(
    sessionmaker: SM, world: dict[str, int], subject: str, body: str
) -> None:
    with pytest.raises(TemplateInvalid):
        await send(sessionmaker, subject=subject, body=body)
    assert await rows(sessionmaker) == []


async def test_links_without_entry_points_refuse_the_send(sessionmaker: SM) -> None:
    await seed(sessionmaker, entries=False)
    with pytest.raises(DomainError, match="точек входа"):
        await send(sessionmaker)
    assert await rows(sessionmaker) == []
    await send(sessionmaker, body="Здравствуйте, {{ name }}!")  # no links in the text: fine


async def test_a_user_disabled_before_the_send_gets_nothing(
    sessionmaker: SM, world: dict[str, int]
) -> None:
    await send(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await session.execute(
            update(User).where(User.id == world["valid"]).values(status="disabled")
        )
    channel = FakeChannel()
    report = await outbox.run_sender_once(
        sessionmaker,
        {"email_user": channel},
        NOW + 12 * 3600,
        recipients=ADMIN,
        link_resolver=un.resolve_notification_links,
        limit=100,
    )
    assert report.cancelled == 1 and report.sent == 5


def test_the_default_text_is_valid_and_has_the_new_sentence() -> None:
    from mtpanel.channels.render import load_default

    source = load_default("user.announcement")
    assert ann.validate_text(source.subject or "", source.body) == []
    assert "Автопереключение прокси" in source.body
    assert "попробуйте другую" not in source.body
    assert ann.uses_links(source.subject or "", source.body)


# --- migration 0008 -----------------------------------------------------------------------------


def test_upgrade_0007_to_0008_adds_the_table_and_keeps_the_rows(tmp_path: Path) -> None:
    import sqlite3

    from mtpanel.db import migrate
    from mtpanel.db.engine import create_empty_database

    path = tmp_path / "old.db"
    create_empty_database(path)
    migrate.upgrade(path, "0007")
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO plans(code, name, kind, created_at, updated_at) VALUES ('p','P','paid',1,1)"
    )
    conn.commit()
    conn.close()
    migrate.upgrade(path)
    migrate.assert_schema_at_head(path)
    assert migrate.current_revision(path) == "0009"
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("SELECT count(*) FROM plans").fetchone() == (1,)
        assert [r[1] for r in conn.execute("PRAGMA table_info(announcements)")] == [
            "id", "token", "subject", "body", "include_expired", "include_telegram",
            "email_count", "telegram_count", "actor", "created_at",
        ]  # fmt: skip
        ins = (
            "INSERT INTO announcements(token, subject, body, actor, created_at)"
            " VALUES (?,'s','b','cli',1)"
        )
        conn.execute(ins, ("t1",))
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            conn.execute(ins, ("t1",))
    finally:
        conn.close()


def test_the_design_docs_carry_the_0008_sql() -> None:
    root = Path(__file__).resolve().parents[2]
    for name in ("docs/design/architecture.md", "docs/design/architecture.ru.md"):
        text = (root / name).read_text(encoding="utf-8")
        for needle in ("CREATE TABLE announcements (", "announce:<announcement id>"):
            assert needle in text, (name, needle)
