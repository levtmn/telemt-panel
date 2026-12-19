"""AlertSink, alert messages, device-overage and notify_failed helpers (design 8.2, 9.4)."""

from __future__ import annotations

import inspect
import json
from typing import Any, Literal, Protocol

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import ChannelError
from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Alert, Notification
from mtpanel.domain import outbox
from mtpanel.domain.outbox import (
    ADMIN_CHANNELS,
    ALERT_PRIORITY,
    USER_CHANNELS,
    AdminRecipients,
    AlertSink,
    FailedNotification,
    alert_context,
    enqueue_device_over,
    enqueue_notify_failed,
    recent_failures,
    run_sender_once,
)
from tests.unit.test_outbox_support import (
    ADMIN,
    ADMIN_CHAT,
    ADMIN_EMAIL_ONLY,
    ADMIN_TG_ONLY,
    FAKE_SECRET,
    FAKE_TOKEN,
    T0,
    FakeChannel,
    add_alert,
    add_row,
    all_rows,
    make_clock,
)


class NotificationSink(Protocol):
    """The alert engine's protocol (domain/alerts.py), reproduced for the compatibility test."""

    async def enqueue(
        self, kind: Literal["fire", "resolve", "repeat"], alert: Alert, repeat_no: int | None = None
    ) -> None: ...


def sink(session: AsyncSession, recipients: AdminRecipients = ADMIN) -> AlertSink:
    return AlertSink(session, recipients, make_clock())


async def messages(session: AsyncSession) -> list[Notification]:
    return await all_rows(session)


# --- the protocol ------------------------------------------------------------------------------


def test_the_sink_matches_the_alert_engine_protocol(session: AsyncSession) -> None:
    candidate: NotificationSink = sink(session)  # structural typing (checked by mypy on use)
    signature = inspect.signature(candidate.enqueue)
    assert list(signature.parameters) == ["kind", "alert", "repeat_no"]
    assert signature.parameters["repeat_no"].default is None
    assert inspect.iscoroutinefunction(candidate.enqueue)
    assert signature.return_annotation in (None, "None")


# --- dedup keys, templates, recipients ---------------------------------------------------------


async def test_fire_resolve_and_repeat_use_the_design_keys(session: AsyncSession) -> None:
    alert = await add_alert(session)
    s = sink(session)
    await s.enqueue("fire", alert)
    await s.enqueue("resolve", alert)
    await s.enqueue("repeat", alert, 1)
    await s.enqueue("repeat", alert, 2)
    rows = await messages(session)
    assert [(r.dedup_key, r.template_key) for r in rows] == [
        (f"alert:{alert.id}:fire", "admin.alert_fired"),
        (f"alert:{alert.id}:resolve", "admin.alert_resolved"),
        (f"alert:{alert.id}:repeat:1", "admin.alert_repeat"),
        (f"alert:{alert.id}:repeat:2", "admin.alert_repeat"),
    ]
    for r in rows:
        assert r.channel == "tg_admin"
        assert r.recipient == ADMIN_CHAT
        assert r.alert_id == alert.id
        assert r.user_id is None
        assert r.status == "pending"
        assert r.not_before == T0
        assert r.created_at == T0


async def test_the_same_message_is_queued_once(session: AsyncSession) -> None:
    alert = await add_alert(session)
    s = sink(session)
    for _ in range(3):
        await s.enqueue("fire", alert)
        await s.enqueue("resolve", alert)
        await s.enqueue("repeat", alert, 4)
    assert len(await messages(session)) == 3


async def test_a_refire_of_the_same_alert_row_sends_nothing_new(session: AsyncSession) -> None:
    alert = await add_alert(session)
    s = sink(session)
    await s.enqueue("fire", alert)
    alert.state = "resolved"
    alert.resolved_at = T0 + 100
    await s.enqueue("resolve", alert)
    alert.state = "firing"  # flapping inside the cooldown re-opens the same row
    alert.resolved_at = None
    await s.enqueue("fire", alert)
    await s.enqueue("resolve", alert)
    assert [r.dedup_key for r in await messages(session)] == [
        f"alert:{alert.id}:fire",
        f"alert:{alert.id}:resolve",
    ]


@pytest.mark.parametrize(
    ("severity", "priority"), [("critical", 1), ("warning", 3), ("info", 5), ("weird", 5)]
)
async def test_priority_follows_severity_for_fire_and_repeat(
    session: AsyncSession, severity: str, priority: int
) -> None:
    # Not persisted: the database refuses an unknown severity, the code must still cope with one.
    alert = make(severity=severity)
    s = sink(session)
    await s.enqueue("fire", alert)
    await s.enqueue("repeat", alert, 1)
    rows = await messages(session)
    assert [r.priority for r in rows] == [priority, priority]


async def test_resolved_messages_have_a_fixed_low_priority(session: AsyncSession) -> None:
    alert = await add_alert(session, severity="critical")
    await sink(session).enqueue("resolve", alert)
    assert (await messages(session))[0].priority == 5


def test_the_priority_table() -> None:
    assert dict(ALERT_PRIORITY) == {"critical": 1, "warning": 3, "info": 5}


async def test_resolved_replies_to_the_fire_message(session: AsyncSession) -> None:
    alert = await add_alert(session, tg_message_id="4242")
    s = sink(session)
    await s.enqueue("fire", alert)
    await s.enqueue("resolve", alert)
    await s.enqueue("repeat", alert, 1)
    fire, resolve, repeat = await messages(session)
    assert fire.reply_to_msg_id is None
    assert resolve.reply_to_msg_id == "4242"
    assert repeat.reply_to_msg_id is None


async def test_resolved_without_a_known_fire_message_has_no_reply_target(
    session: AsyncSession,
) -> None:
    alert = await add_alert(session, tg_message_id=None)
    await sink(session).enqueue("resolve", alert)
    assert (await messages(session))[0].reply_to_msg_id is None


async def test_email_only_configuration_sends_by_email_without_a_reply_target(
    session: AsyncSession,
) -> None:
    alert = await add_alert(session, tg_message_id="4242")
    s = sink(session, ADMIN_EMAIL_ONLY)
    await s.enqueue("fire", alert)
    await s.enqueue("resolve", alert)
    for r in await messages(session):
        assert r.channel == "email_admin"
        assert r.recipient == "admin@example.com,ops@example.com"
        assert r.reply_to_msg_id is None
        assert r.subject


async def test_telegram_wins_when_both_are_configured(session: AsyncSession) -> None:
    alert = await add_alert(session)
    await sink(session, ADMIN).enqueue("fire", alert)
    assert (await messages(session))[0].channel == "tg_admin"
    assert AdminRecipients(telegram_chat_id="").primary() is None


async def test_no_recipients_queue_nothing_and_do_not_fail(
    session: AsyncSession, caplog: pytest.LogCaptureFixture
) -> None:
    alert = await add_alert(session)
    with caplog.at_level("WARNING", logger="mtpanel.domain.outbox"):
        await sink(session, AdminRecipients()).enqueue("fire", alert)
    assert await messages(session) == []
    assert "no admin recipient" in caplog.text


# --- argument validation -----------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["", "fired", "FIRE", "ack", None])
async def test_an_unknown_kind_is_refused(session: AsyncSession, kind: Any) -> None:
    alert = await add_alert(session)
    with pytest.raises(ValueError, match="unknown alert message kind"):
        await sink(session).enqueue(kind, alert)
    assert await messages(session) == []


@pytest.mark.parametrize("repeat_no", [None, 0, -1, True, False, "1", 1.0])
async def test_a_repeat_needs_a_positive_integer(session: AsyncSession, repeat_no: Any) -> None:
    alert = await add_alert(session)
    with pytest.raises(ValueError, match="repeat_no"):
        await sink(session).enqueue("repeat", alert, repeat_no)
    assert await messages(session) == []


async def test_repeat_no_is_ignored_for_fire_and_resolve_keys(session: AsyncSession) -> None:
    alert = await add_alert(session)
    await sink(session).enqueue("fire", alert, 5)
    assert (await messages(session))[0].dedup_key == f"alert:{alert.id}:fire"


async def test_an_alert_without_an_id_is_refused(session: AsyncSession) -> None:
    alert = Alert(
        rule="r",
        subject_key="s",
        severity="info",
        state="firing",
        title="t",
        first_at=T0,
        last_at=T0,
    )
    with pytest.raises(ValueError, match="no id yet"):
        await sink(session).enqueue("fire", alert)


# --- message content ---------------------------------------------------------------------------


async def test_the_fire_message_text(session: AsyncSession) -> None:
    alert = await add_alert(
        session,
        details_json=json.dumps({"node": "de-1", "failed_polls": 3, "note": None}),
        fired_at=T0 - 300,
    )
    await sink(session).enqueue("fire", alert)
    body = (await messages(session))[0].body
    assert body == (
        "[!!] КРИТИЧНО: Узел de-1: API не отвечает\n"
        "node: de-1\n"
        "failed_polls: 3\n"
        "Сработало: 07.10.2026 08:55 МСК\n"
        f"node_api_down · node:3 · №{alert.id}"
    )


async def test_the_resolved_message_text(session: AsyncSession) -> None:
    alert = await add_alert(
        session, state="resolved", fired_at=T0 - 3900, resolved_at=T0, severity="warning"
    )
    await sink(session).enqueue("resolve", alert)
    body = (await messages(session))[0].body
    assert body == (
        "[OK] Восстановлено: Узел de-1: API не отвечает\n"
        "Длилось: 1 ч 5 мин\n"
        "Устранено: 07.10.2026 09:00 МСК\n"
        f"node_api_down · node:3 · №{alert.id}"
    )


async def test_the_repeat_message_text(session: AsyncSession) -> None:
    alert = await add_alert(session, fired_at=T0 - 7500)
    await sink(session).enqueue("repeat", alert, 3)
    body = (await messages(session))[0].body
    assert (
        body.splitlines()[0]
        == "[!!] Не устранено до сих пор (напоминание №3): Узел de-1: API не отвечает"
    )
    assert body.splitlines()[1] == "Длится: 2 ч 5 мин"


async def test_email_copy_of_an_alert_has_the_subject(session: AsyncSession) -> None:
    alert = await add_alert(session, severity="warning", title="Диск заполнен на 91 %")
    await sink(session, ADMIN_EMAIL_ONLY).enqueue("fire", alert)
    row = (await messages(session))[0]
    assert row.subject == "[!] Диск заполнен на 91 %"
    assert row.body.startswith("[!] ВНИМАНИЕ: Диск заполнен на 91 %")


async def test_no_secret_reaches_the_stored_message(session: AsyncSession) -> None:
    alert = await add_alert(
        session,
        title=f"Секрет в заголовке ee{FAKE_SECRET}",
        details_json=json.dumps(
            {"password": "hunter2", "url": f"https://x/?secret={FAKE_SECRET}", "bot": FAKE_TOKEN}
        ),
    )
    await sink(session).enqueue("fire", alert)
    row = (await messages(session))[0]
    text = row.body + (row.subject or "") + row.context_json
    for leak in (FAKE_SECRET, "hunter2", FAKE_TOKEN, FAKE_TOKEN.split(":")[1]):
        assert leak not in text


# --- alert_context -----------------------------------------------------------------------------


def make(**fields: Any) -> Alert:
    base: dict[str, Any] = {
        "id": 12,
        "rule": "node_api_down",
        "subject_key": "node:3",
        "severity": "critical",
        "state": "firing",
        "title": "Заголовок",
        "details_json": None,
        "first_at": T0 - 600,
        "last_at": T0 - 600,
        "fired_at": T0 - 300,
        "resolved_at": None,
        "transitions": 2,
    }
    base.update(fields)
    return Alert(**base)


def test_alert_context_fields() -> None:
    ctx = alert_context(make(), T0, 3)
    assert ctx == {
        "alert_id": 12,
        "rule": "node_api_down",
        "subject_key": "node:3",
        "severity": "critical",
        "severity_mark": "[!!]",
        "severity_word": "КРИТИЧНО",
        "title": "Заголовок",
        "details_lines": [],
        "fired_at_text": "07.10.2026 08:55 МСК",
        "resolved_at_text": "",
        "duration_text": "5 мин",
        "repeat_no": 3,
        "transitions": 2,
    }


def test_alert_context_covers_the_template_contract() -> None:
    from mtpanel.channels.render import TEMPLATE_VARIABLES

    assert set(alert_context(make(), T0)) == TEMPLATE_VARIABLES["admin.alert_fired"]
    assert TEMPLATE_VARIABLES["admin.alert_fired"] == TEMPLATE_VARIABLES["admin.alert_repeat"]


@pytest.mark.parametrize(
    ("severity", "mark", "word"),
    [
        ("critical", "[!!]", "КРИТИЧНО"),
        ("warning", "[!]", "ВНИМАНИЕ"),
        ("info", "[i]", "ИНФО"),
        ("surprise", "[i]", "ИНФО"),
    ],
)
def test_alert_context_severity(severity: str, mark: str, word: str) -> None:
    ctx = alert_context(make(severity=severity), T0)
    assert (ctx["severity_mark"], ctx["severity_word"]) == (mark, word)


def test_the_repeat_number_defaults_to_zero() -> None:
    assert alert_context(make(), T0)["repeat_no"] == 0
    assert alert_context(make(), T0, None)["repeat_no"] == 0
    assert alert_context(make(), T0, 7)["repeat_no"] == 7


def test_the_start_is_fired_at_or_first_at() -> None:
    with_fire = alert_context(make(fired_at=T0 - 120, first_at=T0 - 9000), T0)
    assert with_fire["duration_text"] == "2 мин"
    without = alert_context(make(fired_at=None, first_at=T0 - 3600), T0)
    assert without["duration_text"] == "1 ч"
    assert without["fired_at_text"] == "07.10.2026 08:00 МСК"


def test_the_end_is_resolved_at_or_now() -> None:
    open_alert = alert_context(make(fired_at=T0 - 3600), T0)
    assert open_alert["duration_text"] == "1 ч"
    closed = alert_context(
        make(fired_at=T0 - 3600, resolved_at=T0 - 1800, state="resolved"), T0 + 99999
    )
    assert closed["duration_text"] == "30 мин"
    assert closed["resolved_at_text"] == "07.10.2026 08:30 МСК"


def test_a_clock_step_does_not_make_a_negative_duration() -> None:
    assert alert_context(make(fired_at=T0 + 500), T0)["duration_text"] == "меньше минуты"


@pytest.mark.parametrize(
    ("details", "expected"),
    [
        (None, []),
        ("", []),
        ("not json", []),
        ("[]", []),
        ("{}", []),
        ('{"a": 1, "b": null, "c": "", "d": []}', ["a: 1"]),
        ('{"node": "de-1", "n": 3}', ["node: de-1", "n: 3"]),
        ('["first", "second", null, ""]', ["first", "second"]),
        ('"plain text"', ["plain text"]),
        ("42", ["42"]),
        ('{"a": "x\\ny   z"}', ["a: x\ny   z"]),  # normalised below
    ],
)
def test_alert_details_lines(details: str | None, expected: list[str]) -> None:
    lines = alert_context(make(details_json=details), T0)["details_lines"]
    assert lines == [" ".join(e.split()) if "\n" in e else e for e in expected]


def test_details_are_limited_to_eight_lines_and_two_hundred_characters() -> None:
    nine = json.dumps({f"k{i}": i for i in range(9)})
    lines = alert_context(make(details_json=nine), T0)["details_lines"]
    assert lines[:8] == [f"k{i}: {i}" for i in range(8)]
    assert lines[8] == "… и ещё 1"
    assert len(lines) == 9
    exactly_eight = json.dumps({f"k{i}": i for i in range(8)})
    assert len(alert_context(make(details_json=exactly_eight), T0)["details_lines"]) == 8
    twenty = json.dumps({f"k{i}": i for i in range(28)})
    assert alert_context(make(details_json=twenty), T0)["details_lines"][-1] == "… и ещё 20"
    long_value = json.dumps({"k": "я" * 500})
    (line,) = alert_context(make(details_json=long_value), T0)["details_lines"]
    assert len(line) == 200
    assert line.endswith("…")
    exact = "я" * 197  # "k: " + 197 = 200 characters
    (line2,) = alert_context(make(details_json=json.dumps({"k": exact})), T0)["details_lines"]
    assert line2 == f"k: {exact}"


# --- device overage ----------------------------------------------------------------------------


async def put_device(session: AsyncSession, **overrides: Any) -> Notification | None:
    args: dict[str, Any] = {
        "recipients": ADMIN,
        "episode_id": 7,
        "username": "ivan",
        "display_name": "Иван Петров",
        "devices": 4,
        "allowed": 3,
        "started_at": T0 - 1200,
        "now": T0,
    }
    args.update(overrides)
    return await enqueue_device_over(session, **args)


async def test_device_over_first_notice(session: AsyncSession) -> None:
    row = await put_device(session, user_id=5)
    assert row is not None
    assert row.dedup_key == "devover:7"
    assert row.template_key == "admin.device_over"
    assert (row.channel, row.recipient, row.user_id, row.alert_id) == (
        "tg_admin",
        ADMIN_CHAT,
        5,
        None,
    )
    assert row.priority == 3
    assert row.body == (
        "[!] Превышен лимит устройств: Иван Петров (ivan)\n"
        "Одновременно: 4 устройства, по тарифу допустимо 3\n"
        "С 07.10.2026 08:40 МСК\n"
        "Подключения не ограничиваются: это только отметка для вас."
    )


async def test_device_over_escalation_uses_the_max_key_and_shows_the_new_maximum(
    session: AsyncSession,
) -> None:
    first = await put_device(session)
    grown = await put_device(session, devices=4, max_devices=6)
    again = await put_device(session, devices=4, max_devices=6)
    bigger = await put_device(session, max_devices=7)
    assert first is not None
    assert grown is not None
    assert bigger is not None
    assert again is None
    assert [r.dedup_key for r in await messages(session)] == [
        "devover:7",
        "devover:7:max:6",
        "devover:7:max:7",
    ]
    assert grown.body.splitlines()[0] == "[!!] Устройств стало больше: Иван Петров (ivan)"
    assert grown.body.splitlines()[1] == "Одновременно: 6 устройств, по тарифу допустимо 3"


async def test_device_over_first_notice_is_not_repeated(session: AsyncSession) -> None:
    assert await put_device(session) is not None
    assert await put_device(session) is None
    other_episode = await put_device(session, episode_id=8)
    assert other_episode is not None


async def test_device_over_email_only_and_no_recipient(
    session: AsyncSession, caplog: pytest.LogCaptureFixture
) -> None:
    row = await put_device(session, recipients=ADMIN_EMAIL_ONLY)
    assert row is not None
    assert row.channel == "email_admin"
    assert row.subject == "[!] Устройств: 4 при лимите 3, Иван Петров"
    with caplog.at_level("WARNING", logger="mtpanel.domain.outbox"):
        assert await put_device(session, recipients=AdminRecipients(), episode_id=9) is None
    assert "no admin recipient" in caplog.text


# --- notify_failed -----------------------------------------------------------------------------


async def failed_row(session: AsyncSession, **fields: Any) -> Notification:
    base: dict[str, Any] = {
        "channel": "email_user",
        "status": "failed",
        "attempts": 6,
        "template_key": "user.reminder",
        "recipient": "ivan@example.com",
        "last_error": "SMTP error 550: mailbox unavailable",
        "user_id": 5,
        "claimed_at": T0 - 100,
    }
    base.update(fields)
    return await add_row(session, **base)


async def test_notify_failed_for_a_user_notification(session: AsyncSession) -> None:
    bad = await failed_row(session)
    row = await enqueue_notify_failed(
        session, bad, recipients=ADMIN, user_name="Иван Петров", now=T0
    )
    assert row is not None
    assert row.dedup_key == f"nfail:{bad.id}"
    assert row.template_key == "admin.notify_failed"
    assert (row.channel, row.recipient, row.user_id, row.priority) == ("tg_admin", ADMIN_CHAT, 5, 4)
    assert row.body == (
        f"[!] Не доставлено уведомление №{bad.id}\n"
        "Канал: e-mail пользователю\n"
        "Получатель: ivan@example.com\n"
        "Пользователь: Иван Петров\n"
        "Шаблон: user.reminder\n"
        "Попыток: 6\n"
        "Ошибка: SMTP error 550: mailbox unavailable"
    )
    assert await enqueue_notify_failed(session, bad, recipients=ADMIN, now=T0 + 1) is None  # dedup


async def test_notify_failed_channel_names(session: AsyncSession) -> None:
    bad = await failed_row(session, channel="tg_user", recipient="777")
    row = await enqueue_notify_failed(session, bad, recipients=ADMIN, now=T0)
    assert row is not None
    assert "Канал: Telegram пользователю" in row.body
    assert "Пользователь:" not in row.body  # no name given


@pytest.mark.parametrize("channel", sorted(ADMIN_CHANNELS))
async def test_notify_failed_is_never_created_for_admin_messages(
    session: AsyncSession, channel: str
) -> None:
    bad = await failed_row(
        session, channel=channel, template_key="admin.alert_fired", recipient="1"
    )
    assert await enqueue_notify_failed(session, bad, recipients=ADMIN, now=T0) is None


async def test_notify_failed_is_never_created_for_itself(session: AsyncSession) -> None:
    bad = await failed_row(session, template_key="admin.notify_failed")
    assert await enqueue_notify_failed(session, bad, recipients=ADMIN, now=T0) is None


async def test_notify_failed_needs_an_admin_recipient(session: AsyncSession) -> None:
    bad = await failed_row(session)
    assert await enqueue_notify_failed(session, bad, recipients=AdminRecipients(), now=T0) is None
    mail = await enqueue_notify_failed(session, bad, recipients=ADMIN_EMAIL_ONLY, now=T0)
    assert mail is not None
    assert mail.channel == "email_admin"


async def test_the_error_text_in_notify_failed_is_the_scrubbed_one(session: AsyncSession) -> None:
    bad = await failed_row(session, last_error=f"failed with ee{FAKE_SECRET} and secret=abcdef")
    row = await enqueue_notify_failed(session, bad, recipients=ADMIN, now=T0)
    assert row is not None
    assert FAKE_SECRET not in row.body + row.context_json


async def test_user_channels_set_is_the_complement() -> None:
    assert {"email_user", "tg_user"} == USER_CHANNELS
    assert {"tg_admin", "email_admin"} == ADMIN_CHANNELS
    assert not (USER_CHANNELS & ADMIN_CHANNELS)


# --- recent_failures ---------------------------------------------------------------------------


async def test_recent_failures(session: AsyncSession) -> None:
    old = await failed_row(session, claimed_at=T0 - 5000)
    edge = await failed_row(session, claimed_at=T0 - 3600)
    new = await failed_row(session, claimed_at=T0 - 10)
    await add_row(session, status="sent", claimed_at=T0 - 10)
    await add_row(session, status="pending", claimed_at=T0 - 10)
    result = await recent_failures(session, since=T0 - 3600)
    assert [f.id for f in result] == [new.id, edge.id]  # newest first, boundary included
    assert old.id not in [f.id for f in result]
    first = result[0]
    assert first == FailedNotification(
        id=new.id,
        channel="email_user",
        template_key="user.reminder",
        recipient="ivan@example.com",
        attempts=6,
        last_error="SMTP error 550: mailbox unavailable",
        user_id=5,
        last_attempt_at=T0 - 10,
    )
    assert len(await recent_failures(session, since=0, limit=2)) == 2


async def test_recent_failures_returns_at_most_fifty_by_default(session: AsyncSession) -> None:
    for offset in range(51):
        await failed_row(session, claimed_at=T0 - offset)
    result = await recent_failures(session, since=0)
    assert len(result) == 50
    assert result[0].last_attempt_at == T0  # the newest first; the oldest one is the cut
    assert len(await recent_failures(session, since=0, limit=51)) == 51


# --- through the sender ------------------------------------------------------------------------


async def test_fire_then_resolve_is_threaded_through_the_sender(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    telegram = FakeChannel(prefix="tg")
    async with write_tx(sessionmaker) as s:
        alert = await add_alert(s)
        await sink(s).enqueue("fire", alert)
    await run_sender_once(sessionmaker, {"tg_admin": telegram}, clock, recipients=ADMIN)
    async with read_session(sessionmaker) as s:
        stored = await s.get(Alert, alert.id)
        assert stored is not None
        assert stored.tg_message_id == "tg1"
    # The engine resolves the alert and reads the stored id when it builds the message.
    clock.advance(600)
    async with write_tx(sessionmaker) as s:
        row = await s.get(Alert, alert.id)
        assert row is not None
        row.state, row.resolved_at = "resolved", clock.now()
        await sink(s).enqueue("resolve", row)
    await run_sender_once(sessionmaker, {"tg_admin": telegram}, clock, recipients=ADMIN)
    assert [m.reply_to for m in telegram.sent] == [None, "tg1"]
    assert telegram.sent[1].body.startswith("[OK] Восстановлено")


async def test_a_resolve_queued_before_the_fire_was_sent_still_replies(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    telegram = FakeChannel([ChannelError("transient", "slow"), "tg9"], prefix="tg")
    async with write_tx(sessionmaker) as s:
        alert = await add_alert(s)
        await sink(s).enqueue("fire", alert)
    await run_sender_once(sessionmaker, {"tg_admin": telegram}, clock, recipients=ADMIN)  # fails
    async with write_tx(sessionmaker) as s:
        row = await s.get(Alert, alert.id)
        assert row is not None
        assert row.tg_message_id is None
        row.state, row.resolved_at = "resolved", clock.now()
        await sink(s).enqueue("resolve", row)  # no reply target is known yet
    clock.advance(60)
    await run_sender_once(sessionmaker, {"tg_admin": telegram}, clock, recipients=ADMIN)
    # The fire retry succeeded (id tg9) and the resolve was claimed in the same cycle. Order:
    # fire has priority 1, resolve 5, so the fire went first and the reply target was looked up
    # when the resolve was prepared.
    assert [m.reply_to for m in telegram.sent] == [None, None, "tg9"]


async def test_the_fire_notification_is_the_reply_target_when_the_alert_lost_its_id(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    telegram = FakeChannel(prefix="tg")
    async with write_tx(sessionmaker) as s:
        alert = await add_alert(s)
        await add_row(
            s,
            status="sent",
            dedup=f"alert:{alert.id}:fire",
            alert_id=alert.id,
            template_key="admin.alert_fired",
        )
        fired = (await s.scalars(select(Notification))).one()
        fired.provider_msg_id = "77"
        await sink(s).enqueue("resolve", alert)  # alerts.tg_message_id is empty
    await run_sender_once(sessionmaker, {"tg_admin": telegram}, clock, recipients=ADMIN)
    assert [m.reply_to for m in telegram.sent] == ["77"]


@pytest.mark.parametrize(
    ("channel", "status"),
    [("email_admin", "sent"), ("tg_admin", "pending"), ("tg_admin", "failed")],
)
async def test_only_a_sent_telegram_fire_message_can_be_replied_to(
    sessionmaker: async_sessionmaker[AsyncSession], channel: str, status: str
) -> None:
    clock = make_clock()
    telegram = FakeChannel(prefix="tg")
    async with write_tx(sessionmaker) as s:
        alert = await add_alert(s)
        fired = await add_row(
            s,
            channel=channel,
            status=status,
            dedup=f"alert:{alert.id}:fire",
            alert_id=alert.id,
            template_key="admin.alert_fired",
            not_before=T0 + 10_000,  # keeps a pending fire row out of this sender cycle
        )
        fired.provider_msg_id = "<mail-id@example.com>" if channel == "email_admin" else "77"
        await sink(s).enqueue("resolve", alert)
    await run_sender_once(sessionmaker, {"tg_admin": telegram}, clock, recipients=ADMIN)
    assert [m.reply_to for m in telegram.sent] == [None]


async def test_a_repeat_is_cancelled_when_the_alert_was_acknowledged_meanwhile(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    clock = make_clock()
    telegram = FakeChannel()
    async with write_tx(sessionmaker) as s:
        alert = await add_alert(s)
        await sink(s).enqueue("repeat", alert, 1)
    async with write_tx(sessionmaker) as s:
        row = await s.get(Alert, alert.id)
        assert row is not None
        row.acked_at = clock.now()
    report = await run_sender_once(sessionmaker, {"tg_admin": telegram}, clock, recipients=ADMIN)
    assert (report.cancelled, report.sent) == (1, 0)
    assert telegram.sent == []
    async with read_session(sessionmaker) as s:
        (cancelled,) = (await s.scalars(select(Notification))).all()
        assert cancelled.status == "cancelled"
        assert cancelled.last_error == "the alert was acknowledged"


async def test_alert_recipients_from_settings() -> None:
    settings = Settings(
        env="dev",
        telegram={"admin_user_ids": [1], "admin_chat_id": 123456789},
        smtp={"admin_to": [" a@example.com ", "", "b@example.com"]},
    )
    recipients = AdminRecipients.from_settings(settings)
    assert recipients.telegram_chat_id == "123456789"
    assert recipients.emails == ("a@example.com", "b@example.com")
    assert recipients.email_recipient == "a@example.com,b@example.com"
    assert recipients.primary() == ("tg_admin", "123456789")
    assert recipients.recipient_for("tg_admin") == "123456789"
    assert recipients.recipient_for("email_admin") == "a@example.com,b@example.com"
    assert recipients.recipient_for("email_user") is None
    empty = AdminRecipients.from_settings(Settings(env="dev"))
    assert empty == AdminRecipients()
    assert empty.primary() is None
    assert empty.email_recipient is None
    assert AdminRecipients(emails=("x@example.com",)).primary() == ("email_admin", "x@example.com")


def test_admin_chat_constant() -> None:
    assert ADMIN_TG_ONLY.primary() == ("tg_admin", ADMIN_CHAT)
    assert outbox.TPL_ALERT_FIRED == "admin.alert_fired"
