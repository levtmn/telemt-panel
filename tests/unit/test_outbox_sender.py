"""run_sender_once: full lifecycle scenarios with an in-memory channel and a FakeClock."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import Channel, ChannelError, OutgoingMessage
from mtpanel.channels.render import sample_context
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Notification, NotificationTemplate
from mtpanel.domain import outbox
from mtpanel.domain.outbox import (
    MASKED_LINK,
    SenderReport,
    enqueue,
    run_sender_once,
)
from mtpanel.timeutil import FakeClock, expiry_ts, today_msk
from tests.unit.test_outbox_support import (
    ADMIN,
    ADMIN_CHAT,
    ADMIN_TG_ONLY,
    FAKE_HTTPS_LINK,
    FAKE_LINK,
    FAKE_SECRET,
    FAKE_TOKEN,
    T0,
    FakeChannel,
    HangingChannel,
    add_row,
    add_user,
    all_rows,
    fetch,
    make_clock,
    row_text,
)

SmMaker = async_sessionmaker[AsyncSession]
ALERT = sample_context("admin.alert_fired")


async def put(sm: SmMaker, **overrides: Any) -> int:
    args: dict[str, Any] = {
        "channel": "tg_admin",
        "template_key": "admin.alert_fired",
        "context": ALERT,
        "dedup_key": f"k:{len(overrides)}:{overrides.get('priority', 5)}:{id(overrides)}",
        "recipient": ADMIN_CHAT,
        "now": T0,
    }
    args.update(overrides)
    async with write_tx(sm) as s:
        row = await enqueue(s, **args)
        assert row is not None
        return row.id


async def row_of(sm: SmMaker, nid: int) -> Notification:
    async with read_session(sm) as s:
        return await fetch(s, nid)


async def cycle(
    sm: SmMaker, channels: dict[str, Channel], clock: FakeClock | int, **kwargs: Any
) -> SenderReport:
    kwargs.setdefault("recipients", ADMIN)
    return await run_sender_once(sm, channels, clock, **kwargs)


# --- the happy path ----------------------------------------------------------------------------


async def test_a_pending_notification_is_sent_and_recorded(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    channel = FakeChannel(prefix="tg")
    clock = make_clock()
    report = await cycle(sessionmaker, {"tg_admin": channel}, clock)
    assert (report.claimed, report.sent, report.failed, report.retried) == (1, 1, 0, 0)
    assert report.sent_ids == [nid]
    row = await row_of(sessionmaker, nid)
    assert (row.status, row.attempts, row.provider_msg_id, row.sent_at) == ("sent", 1, "tg1", T0)
    (message,) = channel.sent
    assert message.recipient == ADMIN_CHAT
    assert message.subject is None
    assert message.body == row.body
    assert message.reply_to is None
    assert message.notification_id == nid


async def test_nothing_is_sent_twice(sessionmaker: SmMaker) -> None:
    await put(sessionmaker)
    channel = FakeChannel()
    for _ in range(3):
        await cycle(sessionmaker, {"tg_admin": channel}, make_clock())
    assert len(channel.sent) == 1


async def test_an_empty_outbox_is_a_no_op(sessionmaker: SmMaker) -> None:
    report = await cycle(sessionmaker, {}, make_clock())
    assert report == SenderReport()


async def test_priority_order_within_a_cycle(sessionmaker: SmMaker) -> None:
    await put(sessionmaker, dedup_key="low", priority=9, context={**ALERT, "title": "низкий"})
    await put(sessionmaker, dedup_key="high", priority=1, context={**ALERT, "title": "высокий"})
    await put(sessionmaker, dedup_key="mid", priority=5, context={**ALERT, "title": "средний"})
    channel = FakeChannel()
    await cycle(sessionmaker, {"tg_admin": channel}, make_clock())
    assert [m.body.splitlines()[0].rsplit(": ", 1)[1] for m in channel.sent] == [
        "высокий",
        "средний",
        "низкий",
    ]


async def test_not_before_in_the_future_waits(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker, not_before=T0 + 600)
    channel = FakeChannel()
    clock = make_clock()
    assert (await cycle(sessionmaker, {"tg_admin": channel}, clock)).claimed == 0
    clock.set(T0 + 599)
    assert (await cycle(sessionmaker, {"tg_admin": channel}, clock)).claimed == 0
    clock.set(T0 + 600)
    assert (await cycle(sessionmaker, {"tg_admin": channel}, clock)).sent == 1
    assert (await row_of(sessionmaker, nid)).sent_at == T0 + 600


async def test_the_claim_limit(sessionmaker: SmMaker) -> None:
    for i in range(25):
        await put(sessionmaker, dedup_key=f"n{i}")
    channel = FakeChannel()
    first = await cycle(sessionmaker, {"tg_admin": channel}, make_clock())
    assert (first.claimed, first.sent) == (20, 20)
    second = await cycle(sessionmaker, {"tg_admin": channel}, make_clock())
    assert (second.claimed, second.sent) == (5, 5)
    smaller = await put(sessionmaker, dedup_key="x1"), await put(sessionmaker, dedup_key="x2")
    third = await cycle(sessionmaker, {"tg_admin": channel}, make_clock(), limit=1)
    assert third.claimed == 1
    assert len(smaller) == 2


async def test_each_message_goes_to_its_own_channel(sessionmaker: SmMaker) -> None:
    await put(sessionmaker, dedup_key="a")
    await put(sessionmaker, dedup_key="b", channel="email_admin", recipient="admin@example.com")
    await put(sessionmaker, dedup_key="c", channel="email_user", recipient="u@example.com")
    tg, adm, usr = FakeChannel(), FakeChannel(), FakeChannel()
    await cycle(sessionmaker, {"tg_admin": tg, "email_admin": adm, "email_user": usr}, make_clock())
    assert [len(c.sent) for c in (tg, adm, usr)] == [1, 1, 1]
    assert adm.sent[0].subject == "[!!] Узел de-1: API не отвечает"
    assert adm.sent[0].recipient == "admin@example.com"


# --- failures ----------------------------------------------------------------------------------


async def test_a_failed_send_is_retried_on_the_schedule(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    channel = FakeChannel([ChannelError("transient", "down")] * 3 + ["ok"])
    clock = make_clock()
    sent_at: list[int] = []
    for offset in (0, 60, 360, 1260):
        clock.set(T0 + offset)
        report = await cycle(sessionmaker, {"tg_admin": channel}, clock, recipients=ADMIN_TG_ONLY)
        if report.sent:
            sent_at.append(offset)
    assert sent_at == [1260]
    row = await row_of(sessionmaker, nid)
    assert (row.status, row.attempts, row.last_error) == ("sent", 4, "down")
    # No cycle in between sent anything early.
    assert len(channel.sent) == 4


async def test_nothing_is_attempted_before_the_retry_is_due(sessionmaker: SmMaker) -> None:
    await put(sessionmaker)
    channel = FakeChannel([ChannelError("transient", "down")])
    clock = make_clock()
    await cycle(sessionmaker, {"tg_admin": channel}, clock, recipients=ADMIN_TG_ONLY)
    clock.set(T0 + 59)
    report = await cycle(sessionmaker, {"tg_admin": channel}, clock, recipients=ADMIN_TG_ONLY)
    assert report.claimed == 0
    assert len(channel.sent) == 1


async def test_six_failures_end_in_failed(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    channel = FakeChannel([ChannelError("transient", "down")] * 20)
    clock = make_clock()
    for offset in (0, 60, 360, 1260, 4860, 15660):
        clock.set(T0 + offset)
        await cycle(sessionmaker, {"tg_admin": channel}, clock, recipients=ADMIN_TG_ONLY)
    row = await row_of(sessionmaker, nid)
    assert (row.status, row.attempts) == ("failed", 6)
    clock.set(T0 + 10**6)
    assert (
        await cycle(sessionmaker, {"tg_admin": channel}, clock, recipients=ADMIN_TG_ONLY)
    ).claimed == 0
    assert len(channel.sent) == 6


async def test_a_permanent_error_is_not_retried(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    channel = FakeChannel([ChannelError("permanent", "chat not found")])
    report = await cycle(
        sessionmaker, {"tg_admin": channel}, make_clock(), recipients=ADMIN_TG_ONLY
    )
    assert (report.failed, report.retried) == (1, 0)
    assert report.failed_ids == [nid]
    row = await row_of(sessionmaker, nid)
    assert (row.status, row.attempts, row.last_error) == ("failed", 1, "chat not found")


async def test_rate_limited_honours_retry_after(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    channel = FakeChannel([ChannelError("rate_limited", "flood", retry_after=500)])
    await cycle(sessionmaker, {"tg_admin": channel}, make_clock(), recipients=ADMIN_TG_ONLY)
    assert (await row_of(sessionmaker, nid)).next_attempt_at == T0 + 500


async def test_a_missing_channel_is_a_permanent_failure(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    report = await cycle(sessionmaker, {}, make_clock(), recipients=ADMIN_TG_ONLY)
    assert report.failed == 1
    row = await row_of(sessionmaker, nid)
    assert row.status == "failed"
    assert row.last_error == "channel tg_admin is not configured"


async def test_an_unexpected_exception_keeps_only_its_class_name(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    channel = FakeChannel([RuntimeError(f"boom https://api.telegram.org/bot{FAKE_TOKEN}/send")])
    report = await cycle(
        sessionmaker, {"tg_admin": channel}, make_clock(), recipients=ADMIN_TG_ONLY
    )
    assert report.retried == 1
    row = await row_of(sessionmaker, nid)
    assert row.status == "pending"
    assert row.last_error == "the channel failed unexpectedly (RuntimeError)"
    assert FAKE_TOKEN not in row_text(row)


async def test_a_channel_that_never_answers_times_out(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    hanging = HangingChannel()
    report = await cycle(
        sessionmaker,
        {"tg_admin": hanging},
        make_clock(),
        recipients=ADMIN_TG_ONLY,
        send_timeout_s=0.05,
    )
    assert report.retried == 1
    assert hanging.calls == 1
    row = await row_of(sessionmaker, nid)
    assert (row.status, row.last_error) == ("pending", "the channel did not answer in time")


async def test_a_builtin_timeout_from_the_channel_is_transient(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    channel = FakeChannel([TimeoutError("deadline")])
    await cycle(sessionmaker, {"tg_admin": channel}, make_clock(), recipients=ADMIN_TG_ONLY)
    row = await row_of(sessionmaker, nid)
    assert (row.status, row.last_error) == ("pending", "the channel did not answer in time")


async def test_the_stored_error_is_scrubbed(sessionmaker: SmMaker) -> None:
    nid = await put(sessionmaker)
    err = ChannelError("transient", f"x ee{FAKE_SECRET} y")
    await cycle(
        sessionmaker, {"tg_admin": FakeChannel([err])}, make_clock(), recipients=ADMIN_TG_ONLY
    )
    assert FAKE_SECRET not in row_text(await row_of(sessionmaker, nid))


# --- cancellation by the pre-send check --------------------------------------------------------


async def test_a_reminder_for_a_renewed_user_is_cancelled_not_sent(sessionmaker: SmMaker) -> None:
    expiry = expiry_ts(today_msk(make_clock()))
    async with write_tx(sessionmaker) as s:
        user = await add_user(s, expires_at=expiry)
        uid = user.id
        await add_row(
            s,
            channel="email_user",
            template_key="user.reminder",
            user_id=uid,
            ref_expires_at=expiry,
            dedup="rem:1",
            subject="Напоминание",
            body="Скоро конец",
        )
    async with write_tx(sessionmaker) as s:  # the admin renews the user before the send
        u = await s.get(type(user), uid)
        assert u is not None
        u.expires_at = expiry + 30 * 86400
    channel = FakeChannel()
    report = await cycle(sessionmaker, {"email_user": channel}, make_clock())
    assert (report.claimed, report.cancelled, report.sent) == (1, 1, 0)
    assert channel.sent == []
    async with read_session(sessionmaker) as s:
        (row,) = await all_rows(s)
    assert (row.status, row.attempts, row.last_error) == ("cancelled", 0, "the expiry date changed")


async def test_an_unchanged_reminder_is_sent(sessionmaker: SmMaker) -> None:
    expiry = expiry_ts(today_msk(make_clock()))
    async with write_tx(sessionmaker) as s:
        user = await add_user(s, expires_at=expiry)
        await add_row(
            s,
            channel="email_user",
            template_key="user.reminder",
            user_id=user.id,
            ref_expires_at=expiry,
            subject="Напоминание",
            body="Скоро конец",
        )
    channel = FakeChannel()
    report = await cycle(sessionmaker, {"email_user": channel}, make_clock())
    assert report.sent == 1
    assert channel.sent[0].subject == "Напоминание"
    assert channel.sent[0].body == "Скоро конец"


# --- no transaction during the network call ----------------------------------------------------


async def test_the_channel_is_called_outside_any_write_transaction(sessionmaker: SmMaker) -> None:
    await put(sessionmaker)
    channel = FakeChannel()
    await cycle(sessionmaker, {"tg_admin": channel}, make_clock())
    assert channel.in_write_tx_during_send == [False]


async def test_the_sender_refuses_to_run_inside_a_write_transaction(sessionmaker: SmMaker) -> None:
    async with write_tx(sessionmaker):
        with pytest.raises(RuntimeError, match="not re-entrant"):
            await cycle(sessionmaker, {"tg_admin": FakeChannel()}, make_clock())


async def test_other_writers_are_not_blocked_while_a_send_is_in_flight(
    sessionmaker: SmMaker,
) -> None:
    await put(sessionmaker)
    gate = asyncio.Event()
    entered = asyncio.Event()

    class Slow:
        async def send(self, message: OutgoingMessage) -> str | None:
            entered.set()
            await gate.wait()
            return "1"

    task = asyncio.create_task(cycle(sessionmaker, {"tg_admin": Slow()}, make_clock()))
    await asyncio.wait_for(entered.wait(), 5)
    # A writer can take the write lock while the sender is waiting for the network.
    async with write_tx(sessionmaker) as s:
        await add_row(s, dedup="while-sending")
    gate.set()
    report = await asyncio.wait_for(task, 5)
    assert report.sent == 1


# --- concurrency and restarts ------------------------------------------------------------------


async def test_two_senders_at_once_never_send_a_message_twice(sessionmaker: SmMaker) -> None:
    for i in range(30):
        await put(sessionmaker, dedup_key=f"n{i}", context={**ALERT, "title": f"тревога {i}"})
    one, two = FakeChannel(prefix="a"), FakeChannel(prefix="b")
    reports = await asyncio.gather(
        cycle(sessionmaker, {"tg_admin": one}, make_clock()),
        cycle(sessionmaker, {"tg_admin": two}, make_clock()),
    )
    assert sum(r.sent for r in reports) == 30
    titles = [m.body.splitlines()[0] for m in (*one.sent, *two.sent)]
    assert len(titles) == len(set(titles)) == 30
    async with read_session(sessionmaker) as s:
        assert {r.status for r in await all_rows(s)} == {"sent"}


async def test_a_crash_between_send_and_record_is_recovered_for_admin_messages(
    sessionmaker: SmMaker,
) -> None:
    nid = await put(sessionmaker)
    clock = make_clock()

    class Crash:
        async def send(self, message: OutgoingMessage) -> str | None:
            raise asyncio.CancelledError  # the process is stopped while the call is in flight

    with pytest.raises(asyncio.CancelledError):
        await cycle(sessionmaker, {"tg_admin": Crash()}, clock)
    assert (await row_of(sessionmaker, nid)).status == "sending"  # left for recovery
    # A restarted sender: within five minutes the row is still considered in flight.
    channel = FakeChannel(prefix="m")
    clock.set(T0 + 300)
    assert (await cycle(sessionmaker, {"tg_admin": channel}, clock)).claimed == 0
    clock.set(T0 + 301)
    report = await cycle(sessionmaker, {"tg_admin": channel}, clock)
    assert (report.recovered_requeued, report.sent) == (1, 1)
    row = await row_of(sessionmaker, nid)
    assert (row.status, row.attempts) == ("sent", 2)  # the interrupted attempt counted


async def test_a_crash_is_never_resent_for_user_messages(sessionmaker: SmMaker) -> None:
    async with write_tx(sessionmaker) as s:
        row = await add_row(s, channel="email_user", status="sending", claimed_at=T0 - 1000)
        nid = row.id
    channel = FakeChannel()
    clock = make_clock()
    report = await cycle(sessionmaker, {"email_user": channel}, clock)
    assert (report.recovered_unknown, report.sent) == (1, 0)
    clock.advance(10**6)
    assert (await cycle(sessionmaker, {"email_user": channel}, clock)).claimed == 0
    assert channel.sent == []
    assert (await row_of(sessionmaker, nid)).status == "unknown"


async def test_recovery_can_be_switched_off(sessionmaker: SmMaker) -> None:
    async with write_tx(sessionmaker) as s:
        row = await add_row(s, status="sending", claimed_at=T0 - 1000)
        nid = row.id
    report = await cycle(sessionmaker, {"tg_admin": FakeChannel()}, make_clock(), recover=False)
    assert report.recovered_requeued == 0
    assert (await row_of(sessionmaker, nid)).status == "sending"


async def test_an_error_while_recording_does_not_stop_the_cycle(
    sessionmaker: SmMaker, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    first = await put(sessionmaker, dedup_key="first", priority=1)
    second = await put(sessionmaker, dedup_key="second", priority=2)
    real = outbox.mark_sent
    calls = {"n": 0}

    async def flaky(session: AsyncSession, notification: Any, **kwargs: Any) -> bool:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError(f"database is locked {FAKE_TOKEN}")
        return await real(session, notification, **kwargs)

    monkeypatch.setattr(outbox, "mark_sent", flaky)
    channel = FakeChannel()
    with caplog.at_level("ERROR", logger="mtpanel.domain.outbox"):
        report = await cycle(sessionmaker, {"tg_admin": channel}, make_clock())
    assert (report.internal_errors, report.sent) == (1, 1)
    assert len(channel.sent) == 2  # both were sent
    assert (await row_of(sessionmaker, first)).status == "sending"  # recovered later
    assert (await row_of(sessionmaker, second)).status == "sent"
    assert FAKE_TOKEN not in caplog.text  # only the class name is logged
    assert "RuntimeError" in caplog.text


async def test_cancellation_while_recording_propagates(
    sessionmaker: SmMaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    await put(sessionmaker)

    async def cancelled(*args: Any, **kwargs: Any) -> bool:
        raise asyncio.CancelledError

    monkeypatch.setattr(outbox, "mark_sent", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await cycle(sessionmaker, {"tg_admin": FakeChannel()}, make_clock())


# --- time ---------------------------------------------------------------------------------------


async def test_a_clock_object_is_read_at_every_step(sessionmaker: SmMaker) -> None:
    ids = [await put(sessionmaker, dedup_key=f"c{i}") for i in range(3)]
    clock = make_clock()
    channel = FakeChannel(clock=clock, tick_s=5)
    await cycle(sessionmaker, {"tg_admin": channel}, clock)
    stamps = [(await row_of(sessionmaker, i)).sent_at for i in ids]
    assert stamps == [T0 + 5, T0 + 10, T0 + 15]


async def test_a_fixed_now_is_used_for_everything(sessionmaker: SmMaker) -> None:
    ids = [await put(sessionmaker, dedup_key=f"c{i}") for i in range(3)]
    channel = FakeChannel(clock=make_clock(), tick_s=5)
    await run_sender_once(sessionmaker, {"tg_admin": channel}, T0 + 100, recipients=ADMIN)
    assert [(await row_of(sessionmaker, i)).sent_at for i in ids] == [T0 + 100] * 3


# --- notify_failed for user messages -----------------------------------------------------------


async def test_a_failed_user_message_notifies_the_admin(sessionmaker: SmMaker) -> None:
    async with write_tx(sessionmaker) as s:
        user = await add_user(s, "ivan")
        row = await add_row(
            s,
            channel="email_user",
            template_key="user.reminder",
            recipient="ivan@example.com",
            user_id=user.id,
            subject="s",
            body="b",
        )
        nid = row.id
    mail = FakeChannel([ChannelError("permanent", "SMTP error 550: no such mailbox")])
    telegram = FakeChannel()
    report = await cycle(sessionmaker, {"email_user": mail, "tg_admin": telegram}, make_clock())
    assert (report.failed, report.notify_failed_created) == (1, 1)
    async with read_session(sessionmaker) as s:
        rows = await all_rows(s)
    alert = next(r for r in rows if r.template_key == "admin.notify_failed")
    assert alert.dedup_key == f"nfail:{nid}"
    assert alert.status == "pending"
    assert f"№{nid}" in alert.body
    assert "SMTP error 550: no such mailbox" in alert.body
    # It is delivered on the next cycle.
    report2 = await cycle(sessionmaker, {"email_user": mail, "tg_admin": telegram}, make_clock())
    assert report2.sent == 1
    assert telegram.sent[0].body.startswith("[!] Не доставлено уведомление")


async def test_retries_do_not_notify_the_admin_yet(sessionmaker: SmMaker) -> None:
    async with write_tx(sessionmaker) as s:
        await add_row(
            s, channel="email_user", template_key="user.reminder", recipient="u@example.com"
        )
    mail = FakeChannel([ChannelError("transient", "greylisted")])
    report = await cycle(sessionmaker, {"email_user": mail}, make_clock())
    assert (report.retried, report.failed, report.notify_failed_created) == (1, 0, 0)


# --- links at send time ------------------------------------------------------------------------


class Resolver:
    def __init__(
        self, links: list[dict[str, str]] | None = None, exc: Exception | None = None
    ) -> None:
        self.links = (
            links
            if links is not None
            else [{"label": "Основной", "url": FAKE_LINK, "https_url": FAKE_HTTPS_LINK}]
        )
        self.exc = exc
        self.calls: list[int] = []

    async def __call__(
        self, session: AsyncSession, notification: Notification
    ) -> list[dict[str, str]]:
        self.calls.append(notification.id)
        assert session.in_transaction()
        if self.exc is not None:
            raise self.exc
        return self.links


async def queue_links(sm: SmMaker, **overrides: Any) -> int:
    async with write_tx(sm) as s:
        s.add(
            NotificationTemplate(
                key="user.links",
                channel="email",
                subject="Ваши ссылки, {{ name }}",
                body=(
                    "Здравствуйте, {{ name }}!\n"
                    "{% for l in links %}{{ l.label }}: {{ l.url }}\n{% endfor %}"
                ),
                is_default=False,
                updated_at=T0,
            )
        )
        args: dict[str, Any] = {
            "channel": "email_user",
            "template_key": "user.links",
            "context": {"name": "Иван", "links": [{"label": "Основной", "url": FAKE_LINK}]},
            "dedup_key": "links:7:1",
            "recipient": "ivan@example.com",
            "include_links": True,
            "now": T0,
        }
        args.update(overrides)
        row = await enqueue(s, **args)
        assert row is not None
        return row.id


async def test_links_are_rendered_at_send_time_and_never_stored(sessionmaker: SmMaker) -> None:
    nid = await queue_links(sessionmaker)
    stored = await row_of(sessionmaker, nid)
    assert FAKE_SECRET not in row_text(stored)
    assert stored.body == f"Здравствуйте, Иван!\nОсновной: {MASKED_LINK}"
    resolver = Resolver()
    channel = FakeChannel()
    report = await cycle(
        sessionmaker, {"email_user": channel}, make_clock(), link_resolver=resolver
    )
    assert report.sent == 1
    (message,) = channel.sent
    assert message.subject == "Ваши ссылки, Иван"
    assert message.body == f"Здравствуйте, Иван!\nОсновной: {FAKE_LINK}"  # the real link went out
    assert resolver.calls == [nid]
    after = await row_of(sessionmaker, nid)
    assert after.status == "sent"
    assert after.body == stored.body  # still masked
    assert FAKE_SECRET not in row_text(after)
    async with read_session(sessionmaker) as s:
        for row in await all_rows(s):
            assert FAKE_SECRET not in row_text(row)


async def test_links_required_but_no_resolver_fails_permanently(sessionmaker: SmMaker) -> None:
    nid = await queue_links(sessionmaker)
    channel = FakeChannel()
    report = await cycle(sessionmaker, {"email_user": channel}, make_clock())
    assert report.failed == 1
    assert channel.sent == []  # the masked body is never sent
    row = await row_of(sessionmaker, nid)
    assert (row.status, row.last_error) == ("failed", "links are required but no resolver is set")


async def test_a_resolver_error_is_transient_and_keeps_only_the_class_name(
    sessionmaker: SmMaker,
) -> None:
    nid = await queue_links(sessionmaker)
    resolver = Resolver(exc=RuntimeError(f"cannot load ee{FAKE_SECRET}"))
    channel = FakeChannel()
    report = await cycle(
        sessionmaker, {"email_user": channel}, make_clock(), link_resolver=resolver
    )
    assert (report.retried, report.sent) == (1, 0)
    row = await row_of(sessionmaker, nid)
    assert row.last_error == "cannot resolve links (RuntimeError)"
    assert FAKE_SECRET not in row_text(row)
    assert channel.sent == []


async def test_a_render_error_at_send_time_is_transient(sessionmaker: SmMaker) -> None:
    nid = await queue_links(sessionmaker)
    async with write_tx(sessionmaker) as s:  # the admin breaks the default meanwhile: no variable
        row = await s.get(NotificationTemplate, ("user.links", "email"))
        assert row is not None
        row.body = "{{ missing_variable }}"
    resolver = Resolver()
    channel = FakeChannel()
    report = await cycle(
        sessionmaker, {"email_user": channel}, make_clock(), link_resolver=resolver
    )
    assert report.retried == 1
    stored = await row_of(sessionmaker, nid)
    assert stored.last_error is not None
    assert stored.last_error.startswith("cannot render the message")
    assert channel.sent == []
    assert FAKE_SECRET not in row_text(stored)


async def test_a_message_without_links_is_sent_as_stored_and_the_resolver_is_not_called(
    sessionmaker: SmMaker,
) -> None:
    await put(sessionmaker)
    resolver = Resolver()
    channel = FakeChannel()
    await cycle(sessionmaker, {"tg_admin": channel}, make_clock(), link_resolver=resolver)
    assert resolver.calls == []
    assert len(channel.sent) == 1


async def test_the_context_json_roundtrip_keeps_the_variables_for_the_send_time_render(
    sessionmaker: SmMaker,
) -> None:
    nid = await queue_links(sessionmaker)
    stored = json.loads((await row_of(sessionmaker, nid)).context_json)
    assert stored["name"] == "Иван"
    assert stored["links"] == [
        {"label": "Основной", "url": MASKED_LINK, "https_url": MASKED_LINK, "ru_blocked": False}
    ]


async def test_the_report_counts_everything(sessionmaker: SmMaker) -> None:
    await put(sessionmaker, dedup_key="ok", priority=1)
    await put(sessionmaker, dedup_key="retry", priority=2)
    await put(sessionmaker, dedup_key="dead", priority=3)
    channel = FakeChannel(["1", ChannelError("transient", "x"), ChannelError("permanent", "y")])
    report = await cycle(
        sessionmaker, {"tg_admin": channel}, make_clock(), recipients=ADMIN_TG_ONLY
    )
    assert (report.claimed, report.sent, report.retried, report.failed) == (3, 1, 1, 1)
    assert (report.cancelled, report.skipped, report.internal_errors) == (0, 0, 0)


def test_the_default_send_timeout_is_sixty_seconds() -> None:
    import inspect

    assert outbox.SEND_TIMEOUT_S == 60.0
    default = inspect.signature(outbox.run_sender_once).parameters["send_timeout_s"].default
    assert default == outbox.SEND_TIMEOUT_S
