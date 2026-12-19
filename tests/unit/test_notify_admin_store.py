"""Journal queries, summary, test messages and the channel settings of the notification center."""

from __future__ import annotations

import json
from collections.abc import Mapping

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import Channel
from mtpanel.config import Settings
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Notification, Setting
from mtpanel.domain import notify_admin as na
from mtpanel.domain.errors import Conflict, NotFound, ValidationError
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.timeutil import FakeClock
from mtpanel.worker.notify import (
    BOT_TOKEN_KEY,
    SMTP_PASSWORD_KEY,
    ChannelConfig,
    SenderLoop,
    secret_context,
)
from tests.unit.test_domain_support import make_plan, make_user
from tests.unit.test_notify_admin_support import NOW, add_row, audits, fetch

Sm = async_sessionmaker[AsyncSession]
TOKEN = "123456789:AAFakeFakeFakeFakeFakeFakeFakeFake_123"
TOKEN2 = "987654321:BBFakeFakeFakeFakeFakeFakeFakeFake_987"
PASSWORD = "hunter2-fake-smtp-pw"
KEY = bytes(range(32))
SETTINGS = Settings.model_validate(
    {
        "env": "dev",
        "telegram": {"admin_chat_id": 777000111},
        "smtp": {
            "host": "smtp.example.com",
            "from_addr": "panel@example.com",
            "admin_to": ["boss@example.com"],
        },
    }
)


# --- the journal --------------------------------------------------------------------------------


async def page(sm: Sm, filters: na.NotificationFilters | None = None, number: int = 1):
    async with read_session(sm) as s:
        return await na.list_notifications(s, filters or na.NotificationFilters(), number)


async def test_newest_first_with_id_as_the_tie_break(sessionmaker: Sm) -> None:
    old = await add_row(sessionmaker, created_at=NOW - 500)
    tie_a = await add_row(sessionmaker, created_at=NOW - 10)
    tie_b = await add_row(sessionmaker, created_at=NOW - 10)
    new = await add_row(sessionmaker, created_at=NOW)
    result = await page(sessionmaker)
    assert [r.id for r in result.rows] == [new, tie_b, tie_a, old]
    assert (result.total, result.page, result.pages) == (4, 1, 1)


@pytest.mark.parametrize(("count", "pages"), [(0, 1), (1, 1), (50, 1), (51, 2), (100, 2), (101, 3)])
async def test_page_count_boundaries(sessionmaker: Sm, count: int, pages: int) -> None:
    async with write_tx(sessionmaker) as s:
        for i in range(count):
            s.add(
                na.Notification(  # type: ignore[attr-defined]
                    channel="tg_admin",
                    recipient="1",
                    template_key="admin.digest",
                    context_json="{}",
                    body="b",
                    dedup_key=f"p:{i}",
                    status="sent",
                    not_before=NOW,
                    created_at=NOW - i,
                )
            )
    result = await page(sessionmaker)
    assert result.pages == pages
    assert result.total == count
    assert len(result.rows) == min(count, na.PAGE_SIZE)


async def test_pagination_clamps_and_slices_exactly(sessionmaker: Sm) -> None:
    ids = []
    for i in range(55):
        ids.append(await add_row(sessionmaker, created_at=NOW - i))
    first = await page(sessionmaker, number=1)
    second = await page(sessionmaker, number=2)
    assert [r.id for r in first.rows] == ids[:50]
    assert [r.id for r in second.rows] == ids[50:]
    for beyond in (3, 99, 10**6):
        clamped = await page(sessionmaker, number=beyond)
        assert clamped.page == 2
        assert [r.id for r in clamped.rows] == ids[50:]
    for below in (0, -5):
        assert (await page(sessionmaker, number=below)).page == 1


async def test_each_filter_selects_exactly_its_rows(sessionmaker: Sm) -> None:
    a = await add_row(
        sessionmaker, channel="tg_admin", status="failed", template_key="admin.digest"
    )
    b = await add_row(
        sessionmaker, channel="email_admin", status="sent", template_key="admin.digest"
    )
    c = await add_row(
        sessionmaker, channel="email_user", status="unknown", template_key="user.reminder"
    )
    d = await add_row(sessionmaker, channel="tg_user", status="failed", template_key="user.expired")

    async def ids(**kw: str) -> set[int]:
        return {r.id for r in (await page(sessionmaker, na.NotificationFilters(**kw))).rows}

    assert await ids(status="failed") == {a, d}
    assert await ids(status="sent") == {b}
    assert await ids(kind="admin") == {a, b}
    assert await ids(kind="user") == {c, d}
    assert await ids(channel="email_user") == {c}
    assert await ids(template="admin.digest") == {a, b}
    assert await ids(status="failed", kind="user") == {d}
    assert await ids(status="failed", kind="user", channel="email_user") == set()
    assert await ids() == {a, b, c, d}


async def test_rows_mask_recipients_redact_errors_and_link_users(sessionmaker: Sm) -> None:
    async with write_tx(sessionmaker) as s:
        plan = await make_plan(s)
        user = await make_user(s, plan, "alice", display_name="Алиса")
        user_id = user.id
    leaked = "ee" + "0123456789abcdef" * 2
    row_id = await add_row(
        sessionmaker,
        channel="email_user",
        recipient="alice@example.com",
        user_id=user_id,
        status="failed",
        last_error=f"550 rejected {leaked}",
    )
    ghost = await add_row(sessionmaker, user_id=987654, channel="email_user", recipient="g@x.org")
    result = await page(sessionmaker)
    by_id = {r.id: r for r in result.rows}
    row = by_id[row_id]
    assert row.recipient == "a***@e***.com"
    assert row.last_error is not None
    assert leaked not in row.last_error
    assert (row.user_id, row.user_name, row.user_username) == (user_id, "Алиса", "alice")
    assert row.actions == frozenset()
    assert row.blocked_reason is not None
    assert by_id[ghost].user_id is None  # a user that does not exist is not linked
    assert by_id[ghost].user_name is None


async def test_template_keys_lists_distinct_valid_keys(sessionmaker: Sm) -> None:
    await add_row(sessionmaker, template_key="admin.digest")
    await add_row(sessionmaker, template_key="admin.digest")
    await add_row(sessionmaker, template_key="user.reminder")
    await add_row(sessionmaker, template_key="Not A Key!")
    async with read_session(sessionmaker) as s:
        assert await na.template_keys(s) == ["admin.digest", "user.reminder"]
    keys = na.known_template_keys(["x.custom"])
    assert "admin.test" in keys
    assert "x.custom" in keys
    assert keys == sorted(keys)


async def test_detail_shows_the_stored_text_and_links_the_fallback(sessionmaker: Sm) -> None:
    original = await add_row(
        sessionmaker,
        status="failed",
        attempts=6,
        subject="Тема",
        body="Тело сообщения",
        claimed_at=NOW - 50,
        ref_expires_at=NOW + 99,
        dedup_key="alert:1:fire",
    )
    copy = await add_row(sessionmaker, channel="email_admin", fallback_for=original)
    async with read_session(sessionmaker) as s:
        detail = await na.get_detail(s, original)
        copy_detail = await na.get_detail(s, copy)
    assert (detail.subject, detail.body) == ("Тема", "Тело сообщения")
    assert detail.dedup_key == "alert:1:fire"
    assert detail.ref_expires_at == NOW + 99
    assert detail.fallback_copy == copy
    assert detail.fallback_for is None
    assert copy_detail.fallback_for == original
    assert copy_detail.row.is_fallback is True
    assert na.Action.RETRY in detail.row.actions
    assert detail.timeline[0][1] == "Создано"


@pytest.mark.parametrize("bad", [0, -3, 10**6, 2**70])
async def test_detail_of_a_missing_row_is_not_found(sessionmaker: Sm, bad: int) -> None:
    await add_row(sessionmaker)
    with pytest.raises(NotFound):
        async with read_session(sessionmaker) as s:
            await na.get_detail(s, bad)


async def test_detail_redacts_a_secret_that_slipped_into_the_body(sessionmaker: Sm) -> None:
    leaked = "ee" + "0123456789abcdef" * 2
    row_id = await add_row(sessionmaker, body=f"link {leaked}")
    async with read_session(sessionmaker) as s:
        detail = await na.get_detail(s, row_id)
    assert leaked not in detail.body


# --- summary ------------------------------------------------------------------------------------


async def summarise(sm: Sm, now: int = NOW) -> na.Summary:
    async with read_session(sm) as s:
        return await na.summary(s, now)


async def test_summary_of_an_empty_journal_has_every_key(sessionmaker: Sm) -> None:
    result = await summarise(sessionmaker)
    assert dict(result.counts) == dict.fromkeys(
        ("pending", "sending", "sent", "failed", "cancelled", "suppressed", "unknown"), 0
    )
    assert result.oldest_pending_age is None
    assert dict(result.last_sent) == dict.fromkeys(
        ("tg_admin", "email_admin", "email_user", "tg_user")
    )
    assert result.telegram_outage is False


async def test_status_counts_use_a_24_hour_window_with_an_inclusive_edge(sessionmaker: Sm) -> None:
    edge = NOW - na.STATUS_WINDOW_S
    await add_row(sessionmaker, status="sent", created_at=edge)
    await add_row(sessionmaker, status="sent", created_at=edge - 1)
    await add_row(sessionmaker, status="failed", created_at=NOW)
    await add_row(sessionmaker, status="failed", created_at=NOW - 5)
    await add_row(sessionmaker, status="unknown", created_at=edge + 1)
    counts = dict((await summarise(sessionmaker)).counts)
    assert counts["sent"] == 1
    assert counts["failed"] == 2
    assert counts["unknown"] == 1
    assert counts["pending"] == 0


async def test_oldest_pending_age_counts_only_due_pending_rows(sessionmaker: Sm) -> None:
    await add_row(sessionmaker, status="pending", not_before=NOW - 900)
    await add_row(sessionmaker, status="pending", not_before=NOW - 30)
    await add_row(sessionmaker, status="pending", not_before=NOW + 1)  # not due yet
    await add_row(sessionmaker, status="failed", not_before=NOW - 5000)  # not pending
    await add_row(sessionmaker, status="sending", not_before=NOW - 7000)
    assert (await summarise(sessionmaker)).oldest_pending_age == 900


async def test_a_pending_row_due_exactly_now_has_age_zero(sessionmaker: Sm) -> None:
    await add_row(sessionmaker, status="pending", not_before=NOW)
    assert (await summarise(sessionmaker)).oldest_pending_age == 0


async def test_last_success_per_channel_is_the_latest_sent_at(sessionmaker: Sm) -> None:
    await add_row(sessionmaker, channel="tg_admin", status="sent", sent_at=NOW - 500)
    await add_row(sessionmaker, channel="tg_admin", status="sent", sent_at=NOW - 100)
    await add_row(sessionmaker, channel="tg_admin", status="failed", sent_at=None)
    await add_row(sessionmaker, channel="email_user", status="sent", sent_at=NOW - 7)
    # a row that is not ``sent`` never counts, even with a sent_at left over
    await add_row(sessionmaker, channel="email_admin", status="cancelled", sent_at=NOW - 1)
    last = dict((await summarise(sessionmaker)).last_sent)
    assert last == {
        "tg_admin": NOW - 100,
        "email_admin": None,
        "email_user": NOW - 7,
        "tg_user": None,
    }


@pytest.mark.parametrize(("age", "outage"), [(600, False), (601, True), (60, False)])
async def test_telegram_outage_flag_uses_the_outbox_rule(
    sessionmaker: Sm, age: int, outage: bool
) -> None:
    await add_row(
        sessionmaker, channel="tg_admin", status="pending", attempts=1, not_before=NOW - age
    )
    assert (await summarise(sessionmaker)).telegram_outage is outage


# --- test messages ------------------------------------------------------------------------------


async def put_token(sm: Sm) -> None:
    async with write_tx(sm) as s:
        await na.save_channels(
            s,
            box=SecretBox(KEY),
            actor="admin:1",
            bot_token=TOKEN,
            smtp_password="",
            admin_contact="",
            now=NOW,
        )


async def send_test(sm: Sm, kind: str, now: int, settings: Settings = SETTINGS) -> na.QueuedTest:
    async with write_tx(sm) as s:
        return await na.enqueue_test(s, kind=kind, settings=settings, actor="admin:1", now=now)


async def test_a_telegram_test_is_queued_through_the_outbox(sessionmaker: Sm) -> None:
    await put_token(sessionmaker)
    start = 600 * 3000 + 45  # 45 s into a minute
    queued = await send_test(sessionmaker, "telegram", start)
    row = await fetch(sessionmaker, queued.notification_id)
    assert row.channel == "tg_admin"
    assert row.recipient == "777000111"
    assert row.status == "pending"
    assert row.template_key == na.TPL_TEST
    assert row.dedup_key == f"admintest:tg_admin:{start // 60}"
    assert row.priority == na.TEST_PRIORITY
    assert row.not_before == start
    assert row.created_at == start
    assert row.subject == na.TEST_SUBJECT
    assert "тестовое сообщение" in row.body
    assert row.user_id is None
    (audit,) = await audits(sessionmaker, "notification.test_send")
    assert audit.entity_id == row.id


async def test_an_email_test_goes_to_the_admin_address(sessionmaker: Sm) -> None:
    queued = await send_test(sessionmaker, "email", NOW)
    row = await fetch(sessionmaker, queued.notification_id)
    assert (row.channel, row.recipient) == ("email_admin", "boss@example.com")


async def test_the_sender_delivers_the_test_message_unchanged(sessionmaker: Sm) -> None:
    from mtpanel.domain import outbox

    queued = await send_test(sessionmaker, "email", NOW)
    got = []

    class Chan:
        async def send(self, message):  # type: ignore[no-untyped-def]
            got.append(message)
            return "ok"

    report = await outbox.run_sender_once(sessionmaker, {"email_admin": Chan()}, NOW)
    assert report.sent == 1
    assert got[0].subject == na.TEST_SUBJECT
    assert got[0].recipient == "boss@example.com"
    assert (await fetch(sessionmaker, queued.notification_id)).status == "sent"


async def test_rate_limit_boundary_is_exactly_thirty_seconds(sessionmaker: Sm) -> None:
    await put_token(sessionmaker)
    start = 60 * 5000 + 45  # the next minute starts at +15 s
    await send_test(sessionmaker, "telegram", start)
    for early in (start, start + 1, start + 14, start + 15, start + 29):
        with pytest.raises(Conflict) as refused:
            await send_test(sessionmaker, "telegram", early)
        assert isinstance(refused.value, (na.RateLimited, na.AlreadyQueued))
    with pytest.raises(na.RateLimited) as limited:
        await send_test(sessionmaker, "telegram", start + 29)
    assert limited.value.retry_in == 1
    with pytest.raises(na.RateLimited) as just_started:
        await send_test(sessionmaker, "telegram", start + 1)
    assert just_started.value.retry_in == 29
    second = await send_test(sessionmaker, "telegram", start + 30)  # exactly 30 s: allowed
    assert second.notification_id != 0
    rows = [r for r in await _all(sessionmaker) if r.template_key == na.TPL_TEST]
    assert len(rows) == 2


async def _all(sm: Sm) -> list[Notification]:
    async with read_session(sm) as s:
        return list((await s.execute(select(Notification))).scalars())


async def test_two_clicks_in_one_minute_after_the_limit_are_deduplicated(sessionmaker: Sm) -> None:
    """Limit passed (the first test is old) but the minute's key is taken: AlreadyQueued."""
    await put_token(sessionmaker)
    minute = 60 * 7000
    await add_row(
        sessionmaker,
        channel="tg_admin",
        template_key=na.TPL_TEST,
        dedup_key=f"admintest:tg_admin:{minute // 60}",
        created_at=minute - 3600,  # old enough for the limit, key from this minute
    )
    with pytest.raises(na.AlreadyQueued):
        await send_test(sessionmaker, "telegram", minute + 10)
    assert len([r for r in await _all(sessionmaker) if r.template_key == na.TPL_TEST]) == 1


async def test_the_limit_is_per_channel(sessionmaker: Sm) -> None:
    await put_token(sessionmaker)
    await send_test(sessionmaker, "telegram", NOW)
    queued = await send_test(sessionmaker, "email", NOW)  # same second, other channel
    assert (await fetch(sessionmaker, queued.notification_id)).channel == "email_admin"


async def test_a_non_test_message_does_not_count_for_the_limit(sessionmaker: Sm) -> None:
    await put_token(sessionmaker)
    await add_row(sessionmaker, channel="tg_admin", created_at=NOW)  # an alert, not a test
    await send_test(sessionmaker, "telegram", NOW)


async def test_unknown_kind_and_missing_configuration_are_refused(sessionmaker: Sm) -> None:
    bare = Settings(env="dev")
    with pytest.raises(ValidationError):
        await send_test(sessionmaker, "sms", NOW)
    with pytest.raises(ValidationError) as no_chat:
        await send_test(sessionmaker, "telegram", NOW, bare)
    assert "admin_chat_id" in no_chat.value.message
    with pytest.raises(ValidationError) as no_token:  # chat set, token not stored yet
        await send_test(sessionmaker, "telegram", NOW)
    assert "Токен" in no_token.value.message
    with pytest.raises(ValidationError) as no_smtp:
        await send_test(sessionmaker, "email", NOW, bare)
    assert "[smtp]" in no_smtp.value.message
    no_to = Settings.model_validate({"env": "dev", "smtp": {"host": "h", "from_addr": "a@b.c"}})
    with pytest.raises(ValidationError) as no_rcpt:
        await send_test(sessionmaker, "email", NOW, no_to)
    assert "admin_to" in no_rcpt.value.message
    assert [r for r in await _all(sessionmaker) if r.template_key == na.TPL_TEST] == []


async def test_last_tests_returns_the_newest_per_kind(sessionmaker: Sm) -> None:
    await put_token(sessionmaker)
    async with read_session(sessionmaker) as s:
        assert await na.last_tests(s) == {"telegram": None, "email": None}
    first = await send_test(sessionmaker, "telegram", NOW)
    second = await send_test(sessionmaker, "telegram", NOW + 30 + 60)
    await send_test(sessionmaker, "email", NOW)
    async with read_session(sessionmaker) as s:
        tests = await na.last_tests(s)
    assert tests["telegram"] is not None
    assert tests["telegram"].id == second.notification_id != first.notification_id
    assert tests["email"] is not None
    assert tests["email"].channel == "email_admin"


# --- channel settings ---------------------------------------------------------------------------


async def save(sm: Sm, *, box: SecretBox | None = None, **kwargs: str) -> na.SaveResult:
    values = {"bot_token": "", "smtp_password": "", "admin_contact": ""} | kwargs
    async with write_tx(sm) as s:
        return await na.save_channels(
            s, box=box if box is not None else SecretBox(KEY), actor="admin:1", now=NOW, **values
        )


async def setting(sm: Sm, key: str) -> Setting | None:
    async with read_session(sm) as s:
        return await s.get(Setting, key)


async def test_secrets_are_sealed_exactly_like_the_cli_does(sessionmaker: Sm) -> None:
    result = await save(sessionmaker, bot_token=TOKEN, smtp_password=PASSWORD)
    assert (result.bot_token, result.smtp_password, result.admin_contact) == (True, True, False)
    box = SecretBox(KEY)
    token_row = await setting(sessionmaker, BOT_TOKEN_KEY)
    password_row = await setting(sessionmaker, SMTP_PASSWORD_KEY)
    assert token_row is not None
    assert password_row is not None
    assert token_row.value_json is None
    assert token_row.value_enc is not None
    assert box.open_str(token_row.value_enc, secret_context(BOT_TOKEN_KEY)) == TOKEN
    assert password_row.value_enc is not None
    assert box.open_str(password_row.value_enc, secret_context(SMTP_PASSWORD_KEY)) == PASSWORD
    assert token_row.updated_by == "admin:1"
    assert TOKEN.encode() not in token_row.value_enc  # really encrypted


async def test_the_workers_sender_loop_picks_up_what_the_screen_stored(sessionmaker: Sm) -> None:
    await save(sessionmaker, bot_token=TOKEN, smtp_password=PASSWORD)
    seen: list[ChannelConfig] = []

    def factory(config: ChannelConfig) -> Mapping[str, Channel]:
        seen.append(config)
        return {}

    loop = SenderLoop(
        sessionmaker,
        FakeClock(NOW),
        lambda: AdminRecipients(),
        secret_box=SecretBox(KEY),
        smtp=SETTINGS.smtp,
        channels_factory=factory,
    )
    await loop.channels()
    assert (seen[0].bot_token, seen[0].smtp_password) == (TOKEN, PASSWORD)
    await save(sessionmaker, bot_token=TOKEN2)  # a replaced token is rebuilt, the password stays
    await loop.channels()
    assert (seen[1].bot_token, seen[1].smtp_password) == (TOKEN2, PASSWORD)
    assert loop.builds == 2


async def test_an_empty_secret_keeps_the_stored_blob_byte_for_byte(sessionmaker: Sm) -> None:
    await save(sessionmaker, bot_token=TOKEN, smtp_password=PASSWORD)
    before = (
        await setting(sessionmaker, BOT_TOKEN_KEY),
        await setting(sessionmaker, SMTP_PASSWORD_KEY),
    )
    result = await save(sessionmaker, admin_contact="@boss")
    assert (result.bot_token, result.smtp_password, result.admin_contact) == (False, False, True)
    after = (
        await setting(sessionmaker, BOT_TOKEN_KEY),
        await setting(sessionmaker, SMTP_PASSWORD_KEY),
    )
    assert before[0] is not None
    assert after[0] is not None
    assert before[0].value_enc == after[0].value_enc
    assert before[1] is not None
    assert after[1] is not None
    assert before[1].value_enc == after[1].value_enc


async def test_replacing_a_secret_reseals_and_audits_fingerprints_only(sessionmaker: Sm) -> None:
    await save(sessionmaker, bot_token=TOKEN)
    old = await setting(sessionmaker, BOT_TOKEN_KEY)
    await save(sessionmaker, bot_token=TOKEN2)
    new = await setting(sessionmaker, BOT_TOKEN_KEY)
    assert old is not None
    assert new is not None
    assert old.value_enc != new.value_enc
    first, second = await audits(sessionmaker, "notify.secret_set")
    assert json.loads(first.diff_json or "{}")["replaced"] is False
    diff = json.loads(second.diff_json or "{}")
    assert diff["replaced"] is True
    assert diff["name"] == BOT_TOKEN_KEY
    assert diff["secret_fp"] == {
        "from": na.stored_fingerprint(old.value_enc),
        "to": na.stored_fingerprint(new.value_enc),
    }
    everything = " ".join(f"{a.summary} {a.diff_json}" for a in await audits(sessionmaker))
    for secret in (TOKEN, TOKEN2, TOKEN.split(":")[1], TOKEN2.split(":")[1]):
        assert secret not in everything


async def test_the_password_never_appears_in_the_audit_log(sessionmaker: Sm) -> None:
    await save(sessionmaker, smtp_password=PASSWORD)
    rows = await audits(sessionmaker)
    assert [r.action for r in rows] == ["notify.secret_set"]
    assert PASSWORD not in f"{rows[0].summary} {rows[0].diff_json}"
    assert "SMTP" in (rows[0].summary or "")


async def test_state_shows_set_and_fingerprint_not_the_value(sessionmaker: Sm) -> None:
    async with read_session(sessionmaker) as s:
        empty = await na.channels_state(s)
    assert (empty.bot_token_set, empty.bot_token_fp) == (False, None)
    assert (empty.smtp_password_set, empty.smtp_password_fp) == (False, None)
    assert empty.admin_contact == ""
    await save(sessionmaker, bot_token=TOKEN, admin_contact="  @boss   (daytime) ")
    async with read_session(sessionmaker) as s:
        state = await na.channels_state(s)
    assert state.bot_token_set is True
    assert state.bot_token_fp is not None
    assert len(state.bot_token_fp) == 12
    assert state.smtp_password_set is False
    assert state.admin_contact == "@boss (daytime)"
    assert TOKEN not in repr(state)


async def test_admin_contact_goes_through_the_settings_helper_the_templates_read(
    sessionmaker: Sm,
) -> None:
    from mtpanel.domain.user_notices import load_admin_contact

    await save(sessionmaker, admin_contact="@boss")
    async with read_session(sessionmaker) as s:
        assert await load_admin_contact(s) == "@boss"
    row = await setting(sessionmaker, "notify.admin_contact")
    assert row is not None
    assert json.loads(row.value_json or "null") == "@boss"
    assert row.updated_by == "admin:1"
    assert len(await audits(sessionmaker, "notify.admin_contact_set")) == 1
    again = await save(sessionmaker, admin_contact="@boss")  # unchanged: no write, no audit
    assert again.any is False
    assert len(await audits(sessionmaker, "notify.admin_contact_set")) == 1
    cleared = await save(sessionmaker, admin_contact="")
    assert cleared.admin_contact is True
    async with read_session(sessionmaker) as s:
        assert await load_admin_contact(s) == ""


async def test_contact_length_boundary(sessionmaker: Sm) -> None:
    await save(sessionmaker, admin_contact="c" * 200)
    with pytest.raises(ValidationError) as too_long:
        await save(sessionmaker, admin_contact="c" * 201)
    assert too_long.value.field == "admin_contact"


async def test_invalid_input_raises_with_the_field_and_stores_nothing(sessionmaker: Sm) -> None:
    with pytest.raises(ValidationError) as bad:
        await save(sessionmaker, bot_token="nonsense", smtp_password=PASSWORD)
    assert bad.value.field == "bot_token"
    assert "nonsense" not in bad.value.message
    assert await setting(sessionmaker, BOT_TOKEN_KEY) is None
    assert await setting(sessionmaker, SMTP_PASSWORD_KEY) is None
    assert await audits(sessionmaker) == []


async def test_a_secret_without_a_master_key_is_refused_but_a_contact_is_not(
    sessionmaker: Sm,
) -> None:
    async with write_tx(sessionmaker) as s:
        with pytest.raises(ValidationError) as refused:
            await na.save_channels(
                s,
                box=None,
                actor="admin:1",
                bot_token=TOKEN,
                smtp_password="",
                admin_contact="",
                now=NOW,
            )
    assert "Мастер-ключ" in refused.value.message
    assert TOKEN not in refused.value.message
    async with write_tx(sessionmaker) as s:
        result = await na.save_channels(
            s,
            box=None,
            actor="admin:1",
            bot_token="",
            smtp_password="",
            admin_contact="@x",
            now=NOW,
        )
    assert result.admin_contact is True


async def test_whitespace_only_submission_changes_nothing(sessionmaker: Sm) -> None:
    result = await save(sessionmaker, admin_contact="   ")
    assert result.any is False
    assert await audits(sessionmaker) == []
