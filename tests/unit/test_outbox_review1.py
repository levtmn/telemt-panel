"""Independent review 1 of the outbox: delivery semantics and abuse resistance.

Each test pins a defect found by the review (or a property it attacked and found sound).
"""

from __future__ import annotations

import asyncio
import json
from datetime import date
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import ChannelError, OutgoingMessage
from mtpanel.channels.render import sample_context
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Notification
from mtpanel.domain import outbox
from mtpanel.domain.outbox import (
    AlertSink,
    DigestData,
    DigestUser,
    alert_context,
    claim_due,
    digest_context,
    enqueue,
    enqueue_device_over,
    enqueue_notify_failed,
    mark_failed,
    recover_stuck,
    run_sender_once,
)
from tests.unit.test_outbox_support import (
    ADMIN,
    ADMIN_CHAT,
    ADMIN_TG_ONLY,
    FAKE_SECRET,
    T0,
    FakeChannel,
    add_alert,
    add_row,
    all_rows,
    fetch,
    make_clock,
)

SmMaker = async_sessionmaker[AsyncSession]
ALERT = sample_context("admin.alert_fired")


async def row_of(sm: SmMaker, notification_id: int) -> Notification:
    async with read_session(sm) as s:
        return await fetch(s, notification_id)


class CancelOnNth:
    """A channel that delivers ``n - 1`` messages and is cancelled while sending the n-th."""

    def __init__(self, n: int) -> None:
        self.n = n
        self.sent: list[OutgoingMessage] = []

    async def send(self, message: OutgoingMessage) -> str | None:
        if len(self.sent) + 1 == self.n:
            self.sent.append(message)  # the call began: it may have been delivered
            raise asyncio.CancelledError
        self.sent.append(message)
        return str(len(self.sent))


# --- a shutdown in the middle of a batch ---------------------------------------------------------


async def test_cancellation_returns_the_unattempted_rows_of_the_batch_to_pending(
    sessionmaker: SmMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        ids = [(await add_row(s, priority=i)).id for i in range(1, 6)]  # sent in this order
    channel = CancelOnNth(2)
    with pytest.raises(asyncio.CancelledError):
        await run_sender_once(sessionmaker, {"tg_admin": channel}, make_clock())
    statuses = [(await row_of(sessionmaker, i)).status for i in ids]
    # 1 delivered, 2 in flight (may have been delivered), 3-5 never tried
    assert statuses == ["sent", "sending", "pending", "pending", "pending"]
    assert len(channel.sent) == 2


async def test_user_messages_behind_a_cancelled_one_are_still_sent_after_the_restart(
    sessionmaker: SmMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        ids = [(await add_row(s, channel="email_user", priority=i)).id for i in range(1, 5)]
    clock = make_clock()
    with pytest.raises(asyncio.CancelledError):
        await run_sender_once(sessionmaker, {"email_user": CancelOnNth(1)}, clock)
    clock.advance(3600)  # long after the five-minute window of recover_stuck
    channel = FakeChannel(prefix="m")
    report = await run_sender_once(sessionmaker, {"email_user": channel}, clock)
    rows = [await row_of(sessionmaker, i) for i in ids]
    # The in flight one is "unknown" and is never resent; the three that were never tried go out
    # exactly once. Before the fix all four became "unknown" and three reminders were lost.
    assert [r.status for r in rows] == ["unknown", "sent", "sent", "sent"]
    assert (report.recovered_unknown, report.sent) == (1, 3)
    assert len(channel.sent) == 3


async def test_the_row_in_flight_when_cancelled_is_not_released(sessionmaker: SmMaker) -> None:
    async with write_tx(sessionmaker) as s:
        nid = (await add_row(s)).id
    with pytest.raises(asyncio.CancelledError):
        await run_sender_once(sessionmaker, {"tg_admin": CancelOnNth(1)}, make_clock())
    row = await row_of(sessionmaker, nid)
    assert row.status == "sending"  # it may have been delivered; recover_stuck decides later


async def test_a_failing_release_does_not_hide_the_cancellation(
    sessionmaker: SmMaker, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async with write_tx(sessionmaker) as s:
        for i in range(1, 4):
            await add_row(s, priority=i)

    def broken(sm: SmMaker) -> Any:
        raise RuntimeError("database is locked")

    real = write_tx
    calls = {"n": 0}

    def write_tx_that_fails_in_release(sm: SmMaker) -> Any:
        calls["n"] += 1
        if calls["n"] > 2:  # claim, then the record of the first result; the release is third
            return broken(sm)
        return real(sm)

    monkeypatch.setattr(outbox, "write_tx", write_tx_that_fails_in_release)
    with (
        caplog.at_level("ERROR", logger="mtpanel.domain.outbox"),
        pytest.raises(asyncio.CancelledError),
    ):
        await run_sender_once(sessionmaker, {"tg_admin": CancelOnNth(2)}, make_clock())
    assert "releasing 1 unattempted notifications failed (RuntimeError)" in caplog.text


# --- recover_stuck boundaries --------------------------------------------------------------------


async def test_recover_stuck_is_strictly_more_than_five_minutes(session: AsyncSession) -> None:
    on_time = await add_row(session, status="sending", claimed_at=T0 - 300)
    late = await add_row(session, status="sending", claimed_at=T0 - 301)
    report = await recover_stuck(session, T0)
    assert report.requeued == (late.id,)
    assert (await fetch(session, on_time.id)).status == "sending"


# --- atomic claim, dedup under real concurrency --------------------------------------------------


async def test_many_senders_never_claim_the_same_row_twice(sessionmaker: SmMaker) -> None:
    async with write_tx(sessionmaker) as s:
        for _ in range(60):
            await add_row(s)

    async def claimer() -> list[int]:
        async with write_tx(sessionmaker) as s:
            return [n.id for n in await claim_due(s, T0, limit=8)]

    batches = await asyncio.gather(*(claimer() for _ in range(12)))
    flat = [i for batch in batches for i in batch]
    assert len(flat) == len(set(flat)) == 60


async def test_the_same_dedup_key_from_concurrent_producers_yields_one_row(
    sessionmaker: SmMaker,
) -> None:
    async def produce() -> int | None:
        async with write_tx(sessionmaker) as s:
            row = await enqueue(
                s,
                channel="tg_admin",
                template_key="admin.alert_fired",
                context=ALERT,
                dedup_key="alert:77:fire",
                recipient=ADMIN_CHAT,
                now=T0,
            )
            return None if row is None else row.id

    results = await asyncio.gather(*(produce() for _ in range(8)))
    assert len([r for r in results if r is not None]) == 1
    async with read_session(sessionmaker) as s:
        assert len(await all_rows(s)) == 1


async def test_a_dedup_key_is_honoured_whatever_the_status_of_the_first_row(
    session: AsyncSession,
) -> None:
    for status in ("sent", "failed", "cancelled", "suppressed", "unknown", "sending"):
        await add_row(session, status=status, dedup=f"k:{status}")
        again = await enqueue(
            session,
            channel="tg_admin",
            template_key="admin.alert_fired",
            context=ALERT,
            dedup_key=f"k:{status}",
            recipient=ADMIN_CHAT,
            now=T0,
        )
        assert again is None


# --- suppressed rows without an address ----------------------------------------------------------


@pytest.mark.parametrize("recipient", [None, "", "   "])
async def test_a_suppressed_notification_may_have_no_recipient(
    session: AsyncSession, recipient: str | None
) -> None:
    row = await enqueue(
        session,
        channel="email_user",
        template_key="admin.alert_fired",
        context=ALERT,
        dedup_key=f"rem:none:{len(recipient or '')}",
        recipient=recipient,
        suppress_reason="у пользователя не указан e-mail",
        now=T0,
    )
    assert row is not None
    assert (row.status, row.recipient) == ("suppressed", "")
    assert await claim_due(session, T0 + 10**6) == []


async def test_a_pending_notification_still_needs_a_recipient(session: AsyncSession) -> None:
    with pytest.raises(ValueError, match="recipient"):
        await enqueue(
            session,
            channel="email_user",
            template_key="admin.alert_fired",
            context=ALERT,
            dedup_key="rem:none",
            recipient=None,
            now=T0,
        )


async def test_a_suppressed_notification_with_a_malformed_recipient_is_still_refused(
    session: AsyncSession,
) -> None:
    with pytest.raises(ValueError, match="recipient"):
        await enqueue(
            session,
            channel="email_user",
            template_key="admin.alert_fired",
            context=ALERT,
            dedup_key="rem:bad",
            recipient="a@example.com\r\nBcc: x@example.com",
            suppress_reason="тест",
            now=T0,
        )


# --- oversized free text must not break the alert engine's transaction ---------------------------


async def test_a_runaway_alert_title_does_not_make_the_sink_raise(session: AsyncSession) -> None:
    alert = await add_alert(session, title="Очень длинный заголовок " * 5000)
    await AlertSink(session, ADMIN_TG_ONLY, make_clock()).enqueue("fire", alert)
    (row,) = await all_rows(session)
    context = json.loads(row.context_json)
    assert len(context["title"]) == 300
    assert context["title"].endswith("…")
    assert len(row.body) < 1500


async def test_rule_and_subject_key_are_clipped_too(session: AsyncSession) -> None:
    alert = await add_alert(session, rule="r" * 1000, subject_key="k" * 1000)
    context = alert_context(alert, T0)
    assert len(context["rule"]) == len(context["subject_key"]) == 200


async def test_a_title_with_line_breaks_stays_on_one_line(session: AsyncSession) -> None:
    alert = await add_alert(session, title="первая\r\nBcc: x@example.com\nвторая")
    assert alert_context(alert, T0)["title"] == "первая Bcc: x@example.com вторая"


async def test_device_over_clips_names(session: AsyncSession) -> None:
    row = await enqueue_device_over(
        session,
        recipients=ADMIN_TG_ONLY,
        episode_id=1,
        username="u" * 5000,
        display_name="Имя " * 5000,
        devices=4,
        allowed=3,
        started_at=T0,
        now=T0,
    )
    assert row is not None
    context = json.loads(row.context_json)
    assert len(context["name"]) == len(context["username"]) == 200


async def test_notify_failed_clips_the_user_name(session: AsyncSession) -> None:
    failed = await add_row(session, channel="email_user", status="failed", last_error="boom")
    row = await enqueue_notify_failed(
        session, failed, recipients=ADMIN, user_name="Имя " * 5000, now=T0
    )
    assert row is not None
    assert len(json.loads(row.context_json)["user_name"]) == 200


def test_digest_lines_are_clipped() -> None:
    long = DigestUser(name="Имя " * 500, username="u" * 500, expires_at=T0, plan_name="П" * 500)
    context = digest_context(DigestData(day=date(2026, 10, 7), expiring_today=(long,)))
    assert len(context["expiring_today"][0]) == 300


# --- a recorded failure is never lost to a failing notify_failed ---------------------------------


async def test_mark_failed_arithmetic_for_every_attempt(session: AsyncSession) -> None:
    row = await add_row(session, status="sending")
    delays = []
    for _ in range(5):
        outcome = await mark_failed(session, row, error="x", now=1000)
        assert outcome is not None
        assert outcome.next_attempt_at is not None
        delays.append(outcome.next_attempt_at - 1000)
        row.status = "sending"
    assert delays == [60, 300, 900, 3600, 10800]
    last = await mark_failed(session, row, error="x", now=1000)
    assert last is not None
    assert (last.status, last.attempts, last.next_attempt_at) == ("failed", 6, None)


# --- the sender never leaks a secret into the journal --------------------------------------------


class Leaky:
    """A channel whose error text carries every kind of secret."""

    async def send(self, message: OutgoingMessage) -> str | None:
        raise ChannelError(
            "transient",
            f"boom ee{FAKE_SECRET} https://api.telegram.org/bot123456789:AAFakeTokenForTests_0123456789abcde/x",
        )


async def test_channel_errors_are_scrubbed_before_they_reach_the_journal(
    sessionmaker: SmMaker,
) -> None:
    async with write_tx(sessionmaker) as s:
        nid = (await add_row(s)).id
    await run_sender_once(sessionmaker, {"tg_admin": Leaky()}, make_clock())
    row = await row_of(sessionmaker, nid)
    assert row.last_error is not None
    assert FAKE_SECRET not in row.last_error
    assert "AAFakeToken" not in row.last_error


# --- Telegram unavailable for more than ten minutes (design 8.1) ----------------------------------


async def queue_alert(sm: SmMaker, key: str, now: int) -> int:
    async with write_tx(sm) as s:
        row = await enqueue(
            s,
            channel="tg_admin",
            template_key="admin.alert_fired",
            context=ALERT,
            dedup_key=key,
            recipient=ADMIN_CHAT,
            now=now,
        )
        assert row is not None
        return row.id


async def fallback_ids(sm: SmMaker) -> set[int | None]:
    async with read_session(sm) as s:
        return {r.fallback_for for r in await all_rows(s) if r.fallback_for is not None}


async def test_telegram_outage_needs_a_message_waiting_after_a_failure_for_over_ten_minutes(
    session: AsyncSession,
) -> None:
    assert await outbox.telegram_outage(session, T0) is False
    await add_row(session, status="pending", attempts=1, not_before=T0 - 600)
    assert await outbox.telegram_outage(session, T0) is False  # exactly ten minutes
    assert await outbox.telegram_outage(session, T0 + 1) is True


@pytest.mark.parametrize(
    "fields",
    [
        {"status": "pending", "attempts": 0},  # never tried: the sender may simply be down
        {"status": "failed", "attempts": 6},  # one message's problem
        {"status": "sending", "attempts": 1},
        {"status": "sent", "attempts": 1},
        {"status": "pending", "attempts": 1, "channel": "email_admin"},
        {"status": "pending", "attempts": 1, "fallback_for": 1},
    ],
)
async def test_only_a_failing_telegram_message_counts_as_an_outage(
    session: AsyncSession, fields: dict[str, Any]
) -> None:
    await add_row(session, not_before=T0 - 5000, **fields)
    assert await outbox.telegram_outage(session, T0) is False


async def test_a_message_arriving_in_a_long_outage_falls_back_after_its_first_failure(
    sessionmaker: SmMaker,
) -> None:
    clock = make_clock()
    old = await queue_alert(sessionmaker, "alert:1:fire", T0)
    telegram = FakeChannel([ChannelError("rate_limited", "flood", retry_after=3600)])
    mail = FakeChannel()
    channels = {"tg_admin": telegram, "email_admin": mail}
    await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    assert await fallback_ids(sessionmaker) == set()
    # Eleven minutes into the outage a fresh critical alert is queued; Telegram still fails.
    clock.set(T0 + 660)
    fresh = await queue_alert(sessionmaker, "alert:2:fire", T0 + 660)
    telegram.script.extend([ChannelError("transient", "timeout")])
    report = await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    # the old one by the sweep, the fresh one at once (not after three failures of its own)
    assert await fallback_ids(sessionmaker) == {old, fresh}
    assert report.fallbacks_created == 2
    row = await row_of(sessionmaker, fresh)
    assert (row.status, row.attempts) == ("pending", 1)


async def test_without_an_outage_one_failure_creates_no_copy(sessionmaker: SmMaker) -> None:
    clock = make_clock()
    await queue_alert(sessionmaker, "alert:1:fire", T0)
    telegram = FakeChannel([ChannelError("transient", "timeout")])
    report = await run_sender_once(
        sessionmaker, {"tg_admin": telegram, "email_admin": FakeChannel()}, clock, recipients=ADMIN
    )
    assert (report.retried, report.fallbacks_created) == (1, 0)
    assert await fallback_ids(sessionmaker) == set()


# --- gaps found by mutation checks of the first version ------------------------------


async def test_a_sent_row_has_no_pending_retry_time(session: AsyncSession) -> None:
    row = await add_row(session, status="sending", attempts=2, next_attempt_at=T0 - 5)
    assert await outbox.mark_sent(session, row, provider_msg_id="7", now=T0)
    fresh = await fetch(session, row.id)
    assert (fresh.status, fresh.next_attempt_at, fresh.attempts) == ("sent", None, 3)


async def test_a_cancelled_row_has_no_pending_retry_time(session: AsyncSession) -> None:
    row = await add_row(session, status="pending", attempts=2, next_attempt_at=T0 + 900)
    assert await outbox.mark_cancelled(session, row, reason="renewed", now=T0)
    assert (await fetch(session, row.id)).next_attempt_at is None


async def test_recovery_explains_itself_and_clears_the_retry_time(session: AsyncSession) -> None:
    requeued = await add_row(
        session, status="sending", attempts=1, claimed_at=T0 - 900, next_attempt_at=T0 - 800
    )
    exhausted = await add_row(
        session, status="sending", attempts=5, claimed_at=T0 - 900, next_attempt_at=T0 - 800
    )
    user = await add_row(session, channel="email_user", status="sending", claimed_at=T0 - 900)
    report = await recover_stuck(session, T0)
    assert (report.requeued, report.failed, report.unknown) == (
        (requeued.id,),
        (exhausted.id,),
        (user.id,),
    )
    assert (await fetch(session, requeued.id)).next_attempt_at is None
    assert (await fetch(session, requeued.id)).last_error == (
        "interrupted before the result was recorded; will be resent"
    )
    assert (await fetch(session, exhausted.id)).last_error == (
        "interrupted before the result was recorded; attempts exhausted"
    )
    assert (await fetch(session, user.id)).last_error == (
        "interrupted before the result was recorded; not resent"
    )


async def test_the_report_counts_failed_recoveries(sessionmaker: SmMaker) -> None:
    async with write_tx(sessionmaker) as s:
        await add_row(s, status="sending", attempts=5, claimed_at=T0 - 900)
        await add_row(s, status="sending", attempts=0, claimed_at=T0 - 900)
        await add_row(s, channel="email_user", status="sending", claimed_at=T0 - 900)
    report = await run_sender_once(sessionmaker, {"tg_admin": FakeChannel()}, make_clock())
    assert (report.recovered_failed, report.recovered_requeued, report.recovered_unknown) == (
        1,
        1,
        1,
    )


@pytest.mark.parametrize("details", ["null", "true", "false", '[null, ""]', '""', "{}"])
async def test_details_without_content_add_no_lines(details: str) -> None:
    assert outbox._details_lines(details) == []


def test_scalar_details_become_one_line() -> None:
    assert outbox._details_lines('"Нет ответа"') == ["Нет ответа"]
    assert outbox._details_lines("42") == ["42"]
    assert outbox._details_lines("1.5") == ["1.5"]


async def test_the_sender_works_without_admin_recipients(sessionmaker: SmMaker) -> None:
    async with write_tx(sessionmaker) as s:
        nid = (await add_row(s)).id
    channel = FakeChannel()
    report = await run_sender_once(sessionmaker, {"tg_admin": channel}, make_clock())
    assert (report.sent, len(channel.sent)) == (1, 1)
    assert (await row_of(sessionmaker, nid)).status == "sent"
    # a permanent failure without any e-mail address configured makes no copy and no error
    async with write_tx(sessionmaker) as s:
        bad = (await add_row(s)).id
    report = await run_sender_once(
        sessionmaker,
        {"tg_admin": FakeChannel([ChannelError("permanent", "chat not found")])},
        make_clock(),
    )
    assert (report.failed, report.fallbacks_created, report.internal_errors) == (1, 0, 0)
    assert (await row_of(sessionmaker, bad)).status == "failed"


async def test_a_channel_is_never_called_inside_a_write_transaction(sessionmaker: SmMaker) -> None:
    ready = outbox._Ready("tg_admin", OutgoingMessage(recipient="1", body="x"))
    channel = FakeChannel()
    async with write_tx(sessionmaker):
        with pytest.raises(RuntimeError, match="forbidden inside write_tx"):
            await outbox._send({"tg_admin": channel}, ready, 1.0)
    assert channel.sent == []
    assert await outbox._send({"tg_admin": channel}, ready, 1.0) == "1"


async def test_a_fallback_without_an_admin_address_is_skipped_quietly(
    session: AsyncSession, caplog: pytest.LogCaptureFixture
) -> None:
    failed = await add_row(session, status="failed", attempts=6, context=json.dumps(ALERT))
    with caplog.at_level("WARNING", logger="mtpanel.domain.outbox"):
        assert await outbox.create_fallback(session, failed, T0, ADMIN_TG_ONLY) is None
        assert await outbox.ensure_fallbacks(session, T0, ADMIN_TG_ONLY) == []
    assert caplog.text == ""  # not an error: there is simply nobody to e-mail
