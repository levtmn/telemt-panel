"""outbox.enqueue: dedup, masking, rendering, overrides, validation, transaction ownership."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels.render import TemplateRenderError, sample_context
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Notification, NotificationTemplate
from mtpanel.domain import outbox
from mtpanel.domain.outbox import MASKED_LINK, AdminRecipients, enqueue
from tests.unit.test_outbox_support import (
    ADMIN,
    ADMIN_CHAT,
    ADMIN_EMAIL_ONLY,
    FAKE_HTTPS_LINK,
    FAKE_LINK,
    FAKE_SECRET,
    T0,
    all_rows,
    row_text,
)

ALERT = sample_context("admin.alert_fired")


async def put(session: AsyncSession, **overrides: Any) -> Notification | None:
    args: dict[str, Any] = {
        "channel": "tg_admin",
        "template_key": "admin.alert_fired",
        "context": ALERT,
        "dedup_key": "alert:12:fire",
        "recipient": ADMIN_CHAT,
        "now": T0,
    }
    args.update(overrides)
    return await enqueue(session, **args)


async def count(session: AsyncSession) -> int:
    return int(await session.scalar(select(func.count()).select_from(Notification)) or 0)


# --- the stored row -------------------------------------------------------------------------


async def test_the_stored_row(session: AsyncSession) -> None:
    row = await put(session)
    assert row is not None
    assert row.id > 0
    assert row.channel == "tg_admin"
    assert row.recipient == ADMIN_CHAT
    assert row.template_key == "admin.alert_fired"
    assert row.dedup_key == "alert:12:fire"
    assert row.status == "pending"
    assert row.priority == 5
    assert row.not_before == T0
    assert row.created_at == T0
    assert row.attempts == 0
    assert row.next_attempt_at is None
    assert row.claimed_at is None
    assert row.sent_at is None
    assert row.provider_msg_id is None
    assert row.reply_to_msg_id is None
    assert row.fallback_for is None
    assert row.user_id is None
    assert row.alert_id is None
    assert row.ref_expires_at is None
    assert row.include_links is False
    assert row.last_error is None
    assert row.subject is None  # Telegram has no subject
    assert row.body.startswith("[!!] КРИТИЧНО: Узел de-1: API не отвечает")
    assert json.loads(row.context_json)["rule"] == "node_api_down"


async def test_optional_fields_are_stored(session: AsyncSession) -> None:
    row = await put(
        session,
        priority=2,
        not_before=T0 + 600,
        user_id=7,
        alert_id=12,
        ref_expires_at=T0 + 86400,
        include_links=True,
        reply_to="555",
    )
    assert row is not None
    assert (row.priority, row.not_before, row.user_id, row.alert_id) == (2, T0 + 600, 7, 12)
    assert (row.ref_expires_at, row.include_links, row.reply_to_msg_id) == (T0 + 86400, True, "555")
    assert row.created_at == T0  # created_at is "now", not not_before


async def test_not_before_zero_is_respected(session: AsyncSession) -> None:
    row = await put(session, not_before=0)
    assert row is not None
    assert row.not_before == 0


async def test_an_email_notification_gets_a_subject(session: AsyncSession) -> None:
    row = await put(session, channel="email_admin", recipient="admin@example.com", dedup_key="e:1")
    assert row is not None
    assert row.subject == "[!!] Узел de-1: API не отвечает"
    assert row.body.startswith("[!!] КРИТИЧНО")


async def test_the_channel_may_be_an_enum_member(session: AsyncSession) -> None:
    from mtpanel.db.enums import NotificationChannel

    row = await put(session, channel=NotificationChannel.TG_ADMIN)
    assert row is not None
    assert row.channel == "tg_admin"


async def test_enqueue_returns_a_persistent_row(session: AsyncSession) -> None:
    row = await put(session)
    assert row is not None
    session.expunge_all()
    loaded = await session.get(Notification, row.id)
    assert loaded is not None
    assert loaded.body == row.body


# --- dedup ------------------------------------------------------------------------------------


async def test_the_same_dedup_key_is_ignored(session: AsyncSession) -> None:
    first = await put(session)
    second = await put(session, context={**ALERT, "title": "другой заголовок"}, priority=1)
    assert first is not None
    assert second is None
    assert await count(session) == 1
    rows = await all_rows(session)
    assert "другой заголовок" not in rows[0].body  # the original is untouched
    assert rows[0].priority == 5


async def test_different_keys_make_different_rows(session: AsyncSession) -> None:
    assert await put(session, dedup_key="a") is not None
    assert await put(session, dedup_key="b") is not None
    assert await put(session, dedup_key="A") is not None  # keys are case-sensitive
    assert await count(session) == 3


async def test_dedup_holds_across_channels(session: AsyncSession) -> None:
    assert await put(session) is not None
    other = await put(session, channel="email_admin", recipient="a@example.com")
    assert other is None  # the key is globally unique


async def test_dedup_holds_for_every_status(session: AsyncSession) -> None:
    for status in ("pending", "sending", "sent", "failed", "cancelled", "suppressed", "unknown"):
        from tests.unit.test_outbox_support import add_row

        await add_row(session, dedup=f"k:{status}", status=status)
        assert await put(session, dedup_key=f"k:{status}") is None


async def test_two_writers_racing_on_one_key_make_one_row(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async def producer() -> Notification | None:
        async with write_tx(sessionmaker) as s:
            return await put(s)

    results = await asyncio.gather(*(producer() for _ in range(6)))
    assert sum(r is not None for r in results) == 1
    async with read_session(sessionmaker) as s:
        assert await count(s) == 1


async def test_a_lost_insert_race_returns_none(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.unit.test_outbox_support import add_row

    await add_row(session, dedup="alert:12:fire")

    async def blind(*args: object, **kwargs: object) -> None:
        return None  # the existence pre-check "misses" the row

    monkeypatch.setattr(session, "scalar", blind)
    assert await put(session) is None  # ON CONFLICT DO NOTHING catches it
    monkeypatch.undo()
    assert await count(session) == 1


# --- masking -----------------------------------------------------------------------------------


async def test_secrets_in_the_context_are_masked(session: AsyncSession) -> None:
    ctx = {
        **ALERT,
        "password": "hunter2",
        "api_auth": "Bearer abcdef",
        "note": f"secret={FAKE_SECRET}",
        "details_lines": [f"link ee{FAKE_SECRET}7777 inside"],
    }
    row = await put(session, context=ctx)
    assert row is not None
    text = row_text(row)
    assert "hunter2" not in text
    assert "abcdef" not in text
    assert FAKE_SECRET not in text
    stored = json.loads(row.context_json)
    assert stored["password"] == "***"
    assert stored["api_auth"] == "***"


async def test_a_secret_that_reaches_the_rendered_body_is_masked(session: AsyncSession) -> None:
    session.add(
        NotificationTemplate(
            key="admin.alert_fired",
            channel="telegram",
            subject=None,
            body="{{ title }} / {{ note }}",
            is_default=False,
            updated_at=T0,
        )
    )
    await session.flush()
    row = await put(session, context={**ALERT, "note": "x"}, dedup_key="m1")
    assert row is not None
    # Context values are masked before rendering, and the rendered text is masked again.
    row2 = await put(session, context={**ALERT, "note": f"ee{FAKE_SECRET}aa"}, dedup_key="m2")
    assert row2 is not None
    assert FAKE_SECRET not in row2.body
    assert "***" in row2.body


async def test_links_are_never_stored_raw(session: AsyncSession) -> None:
    session.add(
        NotificationTemplate(
            key="user.links",
            channel="email",
            subject="Ваши ссылки",
            body=(
                "Здравствуйте, {{ name }}!\n"
                "{% for l in links %}{{ l.label }}: {{ l.url }} | {{ l.https_url }}\n{% endfor %}"
            ),
            is_default=False,
            updated_at=T0,
        )
    )
    await session.flush()
    links = [
        {"label": "Основной", "url": FAKE_LINK, "https_url": FAKE_HTTPS_LINK},
        {"label": "Зеркало", "url": FAKE_LINK + "1", "https_url": FAKE_HTTPS_LINK + "1"},
    ]
    row = await enqueue(
        session,
        channel="email_user",
        template_key="user.links",
        context={"name": "Иван", "links": links},
        dedup_key="links:7:1",
        recipient="ivan@example.com",
        include_links=True,
        user_id=7,
        now=T0,
    )
    assert row is not None
    text = row_text(row)
    assert FAKE_SECRET not in text
    assert "tg://proxy" not in text
    assert "t.me/proxy" not in text
    stored = json.loads(row.context_json)
    assert stored["links"] == [
        {"label": "Основной", "url": MASKED_LINK, "https_url": MASKED_LINK, "ru_blocked": False},
        {"label": "Зеркало", "url": MASKED_LINK, "https_url": MASKED_LINK, "ru_blocked": False},
    ]
    assert row.body == (
        f"Здравствуйте, Иван!\nОсновной: {MASKED_LINK} | {MASKED_LINK}\n"
        f"Зеркало: {MASKED_LINK} | {MASKED_LINK}"
    )
    assert row.subject == "Ваши ссылки"
    assert row.include_links is True


@pytest.mark.parametrize(
    "links",
    [[], None, "not a list", [FAKE_LINK], [{"url": FAKE_LINK}], 5, {"a": FAKE_LINK}],
)
async def test_odd_links_values_never_leak(session: AsyncSession, links: object) -> None:
    row = await put(session, context={**ALERT, "links": links}, dedup_key="odd")
    assert row is not None
    assert FAKE_SECRET not in row_text(row)
    stored = json.loads(row.context_json)["links"]
    assert isinstance(stored, list)
    assert all(entry["url"] == MASKED_LINK for entry in stored)


async def test_the_masked_link_constant_matches_the_design() -> None:
    assert MASKED_LINK == "ee3f…***"


async def test_a_secret_in_a_label_is_masked(session: AsyncSession) -> None:
    row = await put(
        session,
        context={**ALERT, "links": [{"label": f"ee{FAKE_SECRET}", "url": "x"}]},
        dedup_key="lab",
    )
    assert row is not None
    assert FAKE_SECRET not in row_text(row)


async def test_the_context_size_is_bounded(session: AsyncSession) -> None:
    huge = {**ALERT, "details_lines": ["я" * 1000] * 100}
    with pytest.raises(ValueError, match="too large"):
        await put(session, context=huge)
    assert await count(session) == 0


async def test_the_context_size_limit_is_exactly_64_kib(session: AsyncSession) -> None:
    def dump(pad: str) -> int:
        context = {**ALERT, "pad": pad}
        return len(
            json.dumps(context, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        )

    room = 64 * 1024 - dump("")
    row = await put(session, context={**ALERT, "pad": "x" * room}, dedup_key="fits")
    assert row is not None
    assert len(row.context_json.encode()) == 64 * 1024
    with pytest.raises(ValueError, match="too large"):
        await put(session, context={**ALERT, "pad": "x" * (room + 1)}, dedup_key="over")
    assert await count(session) == 1


async def test_the_context_limit_counts_bytes_not_characters(session: AsyncSession) -> None:
    # 40 000 Cyrillic letters are 80 000 bytes but fewer than 65 536 characters.
    with pytest.raises(ValueError, match="too large"):
        await put(session, context={**ALERT, "pad": "я" * 40_000})


# --- templates: defaults and edited ones -------------------------------------------------------


async def edit_template(
    session: AsyncSession, *, channel: str, body: str, subject: str | None, is_default: bool
) -> None:
    session.add(
        NotificationTemplate(
            key="admin.alert_fired",
            channel=channel,
            subject=subject,
            body=body,
            is_default=is_default,
            updated_at=T0,
        )
    )
    await session.flush()


async def test_an_edited_template_is_used(session: AsyncSession) -> None:
    await edit_template(
        session, channel="telegram", body="ТРЕВОГА {{ title }}", subject=None, is_default=False
    )
    row = await put(session)
    assert row is not None
    assert row.body == "ТРЕВОГА Узел de-1: API не отвечает"


async def test_the_edit_for_another_channel_is_not_used(session: AsyncSession) -> None:
    await edit_template(
        session,
        channel="email",
        body="ПИСЬМО {{ title }}",
        subject="S {{ rule }}",
        is_default=False,
    )
    tg = await put(session, dedup_key="t1")
    mail = await put(session, channel="email_admin", recipient="a@example.com", dedup_key="t2")
    assert tg is not None
    assert mail is not None
    assert tg.body.startswith("[!!] КРИТИЧНО")
    assert (mail.subject, mail.body) == ("S node_api_down", "ПИСЬМО Узел de-1: API не отвечает")


async def test_a_row_marked_default_is_ignored(session: AsyncSession) -> None:
    await edit_template(
        session, channel="telegram", body="СТАРЫЙ ТЕКСТ", subject=None, is_default=True
    )
    row = await put(session)
    assert row is not None
    assert row.body.startswith("[!!] КРИТИЧНО")


async def test_a_broken_edit_falls_back_to_the_default(
    session: AsyncSession, caplog: pytest.LogCaptureFixture
) -> None:
    await edit_template(
        session, channel="telegram", body="{{ no_such_variable }}", subject=None, is_default=False
    )
    with caplog.at_level("WARNING", logger="mtpanel.domain.outbox"):
        row = await put(session)
    assert row is not None
    assert row.body.startswith("[!!] КРИТИЧНО")
    assert "edited template admin.alert_fired/telegram failed" in caplog.text


async def test_an_edited_email_template_without_a_subject_falls_back(
    session: AsyncSession,
) -> None:
    await edit_template(session, channel="email", body="ПИСЬМО", subject=None, is_default=False)
    row = await put(session, channel="email_admin", recipient="a@example.com")
    assert row is not None
    assert row.subject == "[!!] Узел de-1: API не отвечает"
    assert row.body.startswith("[!!] КРИТИЧНО")


async def test_a_context_missing_a_variable_of_the_default_raises(session: AsyncSession) -> None:
    partial = {k: v for k, v in ALERT.items() if k != "title"}
    with pytest.raises(TemplateRenderError, match="undefined"):
        await put(session, context=partial)
    assert await count(session) == 0


async def test_an_unknown_template_key_raises(session: AsyncSession) -> None:
    with pytest.raises(TemplateRenderError, match="no default template"):
        await put(session, template_key="user.no_such_template")
    assert await count(session) == 0


# --- suppressed rows ---------------------------------------------------------------------------


async def test_a_suppressed_notification_is_stored_with_its_reason(session: AsyncSession) -> None:
    row = await put(
        session,
        channel="email_user",
        recipient="ivan@example.com",
        suppress_reason="у пользователя не указан e-mail",
        dedup_key="rem:1",
    )
    assert row is not None
    assert row.status == "suppressed"
    assert row.last_error == "у пользователя не указан e-mail"
    assert row.attempts == 0
    # It is never claimed.
    assert await outbox.claim_due(session, T0 + 10**6) == []


# --- recipients and validation -----------------------------------------------------------------


async def test_the_recipient_comes_from_the_admin_recipients(session: AsyncSession) -> None:
    tg = await enqueue(
        session,
        channel="tg_admin",
        template_key="admin.alert_fired",
        context=ALERT,
        dedup_key="r1",
        admin=ADMIN,
        now=T0,
    )
    mail = await enqueue(
        session,
        channel="email_admin",
        template_key="admin.alert_fired",
        context=ALERT,
        dedup_key="r2",
        admin=ADMIN,
        now=T0,
    )
    assert tg is not None
    assert mail is not None
    assert tg.recipient == ADMIN_CHAT
    assert mail.recipient == "admin@example.com,ops@example.com"


async def test_an_explicit_recipient_beats_the_admin_recipients(session: AsyncSession) -> None:
    row = await put(session, recipient="999", admin=ADMIN)
    assert row is not None
    assert row.recipient == "999"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"recipient": None},  # no recipient and no admin
        {"recipient": None, "admin": AdminRecipients()},
        {"recipient": None, "admin": ADMIN_EMAIL_ONLY},  # tg_admin but only e-mail configured
        {"recipient": ""},
        {"recipient": "   "},
        {"recipient": "12\n34"},
        {"recipient": "12\x0034"},
        {"recipient": "x" * 513},
        {"recipient": 12345},
    ],
)
async def test_a_missing_or_malformed_recipient_is_refused(
    session: AsyncSession, kwargs: dict[str, Any]
) -> None:
    with pytest.raises(ValueError, match="recipient"):
        await put(session, **kwargs)
    assert await count(session) == 0


async def test_the_recipient_is_stripped_and_a_long_list_is_allowed(session: AsyncSession) -> None:
    row = await put(session, recipient="  123  ")
    assert row is not None
    assert row.recipient == "123"
    row2 = await put(session, recipient="x" * 512, dedup_key="long")
    assert row2 is not None


async def test_the_admin_recipients_are_not_used_for_user_channels(session: AsyncSession) -> None:
    with pytest.raises(ValueError, match="recipient"):
        await put(session, channel="email_user", recipient=None, admin=ADMIN)


@pytest.mark.parametrize(
    "dedup_key",
    ["", "has space", "tab\there", "new\nline", "кириллица", "a" * 201, "x\x00y", 5, None],
)
async def test_a_bad_dedup_key_is_refused(session: AsyncSession, dedup_key: object) -> None:
    with pytest.raises(ValueError, match="dedup_key"):
        await put(session, dedup_key=dedup_key)


async def test_the_longest_dedup_key_is_accepted(session: AsyncSession) -> None:
    assert await put(session, dedup_key="k" * 200) is not None
    assert await put(session, dedup_key="!~") is not None


@pytest.mark.parametrize("channel", ["", "sms", "TG_ADMIN", "tg-admin", None])
async def test_an_unknown_channel_is_refused(session: AsyncSession, channel: object) -> None:
    with pytest.raises(ValueError, match="is not a valid NotificationChannel"):
        await put(session, channel=channel)
    assert await count(session) == 0


# --- the caller owns the transaction -----------------------------------------------------------


async def test_enqueue_does_not_commit(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with sessionmaker() as s:
        row = await put(s)
        assert row is not None
        await s.rollback()
    async with read_session(sessionmaker) as s:
        assert await count(s) == 0


async def test_a_failing_transaction_leaves_nothing_behind(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async def failing_transaction() -> None:
        async with write_tx(sessionmaker) as s:
            await put(s)
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await failing_transaction()
    async with read_session(sessionmaker) as s:
        assert await count(s) == 0


async def test_a_committed_row_is_visible_to_the_next_reader(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as s:
        await put(s)
    async with read_session(sessionmaker) as s:
        assert await count(s) == 1
