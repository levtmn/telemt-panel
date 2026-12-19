"""Retry / cancel / mark-checked: every transition allowed or forbidden, audit, races."""

from __future__ import annotations

import json

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import OutgoingMessage
from mtpanel.db.engine import write_tx
from mtpanel.domain import notify_admin as na
from mtpanel.domain import outbox
from mtpanel.domain.errors import Conflict, NotFound
from tests.unit.test_notify_admin_support import CHAT, NOW, add_row, audits, fetch

Sm = async_sessionmaker[AsyncSession]
STATUSES = ("pending", "sending", "sent", "failed", "cancelled", "suppressed", "unknown")
CHANNELS = ("tg_admin", "email_admin", "email_user", "tg_user")
ACTIONS = {
    na.Action.RETRY: na.retry,
    na.Action.CANCEL: na.cancel,
    na.Action.CHECKED: na.mark_checked,
}
AUDIT_NAME = {
    na.Action.RETRY: "notification.retry",
    na.Action.CANCEL: "notification.cancel",
    na.Action.CHECKED: "notification.mark_checked",
}


@pytest.mark.parametrize("action", list(na.Action))
@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("channel", CHANNELS)
async def test_every_cell_of_the_table_is_applied_or_refused_without_a_trace(
    sessionmaker: Sm, channel: str, status: str, action: na.Action
) -> None:
    row_id = await add_row(
        sessionmaker, channel=channel, status=status, attempts=3, last_error="boom"
    )
    allowed = action in na.allowed_actions(channel, status, "boom")
    try:
        async with write_tx(sessionmaker) as s:
            await ACTIONS[action](s, row_id, actor="admin:1", now=NOW)
        applied = True
    except Conflict:
        applied = False
    assert applied is allowed
    after = await fetch(sessionmaker, row_id)
    rows = await audits(sessionmaker, AUDIT_NAME[action])
    if allowed:
        assert len(rows) == 1
    else:
        assert rows == []
        assert (after.status, after.attempts, after.last_error) == (status, 3, "boom")


@pytest.mark.parametrize("status", ["failed", "unknown"])
@pytest.mark.parametrize("channel", ["tg_admin", "email_admin"])
async def test_retry_puts_the_row_back_to_pending_with_a_fresh_schedule(
    sessionmaker: Sm, channel: str, status: str
) -> None:
    row_id = await add_row(
        sessionmaker,
        channel=channel,
        status=status,
        attempts=6,
        not_before=NOW - 99999,
        next_attempt_at=NOW + 500,
        claimed_at=NOW - 300,
        last_error="Telegram 502",
    )
    async with write_tx(sessionmaker) as s:
        result = await na.retry(s, row_id, actor="admin:1", now=NOW)
    assert (result.from_status, result.to_status) == (status, "pending")
    after = await fetch(sessionmaker, row_id)
    assert after.status == "pending"
    assert after.attempts == 0
    assert after.not_before == NOW
    assert after.next_attempt_at is None
    assert after.claimed_at is None
    assert after.last_error == "Telegram 502"  # the history stays
    audit = (await audits(sessionmaker, "notification.retry"))[0]
    assert audit.actor == "admin:1"
    assert audit.entity_type == "notification"
    assert audit.entity_id == row_id
    diff = json.loads(audit.diff_json or "{}")
    assert diff["from"] == status
    assert diff["to"] == "pending"
    assert diff["attempts_before"] == 6


async def test_a_retried_row_is_claimed_and_sent_by_the_real_sender(sessionmaker: Sm) -> None:
    row_id = await add_row(sessionmaker, status="failed", attempts=6, last_error="x")
    async with write_tx(sessionmaker) as s:
        await na.retry(s, row_id, actor="admin:1", now=NOW)
    sent: list[OutgoingMessage] = []

    class Chan:
        async def send(self, message: OutgoingMessage) -> str | None:
            sent.append(message)
            return "m1"

    report = await outbox.run_sender_once(sessionmaker, {"tg_admin": Chan()}, NOW)
    assert report.sent == 1
    assert [m.recipient for m in sent] == [CHAT]
    assert (await fetch(sessionmaker, row_id)).status == "sent"


async def test_cancel_a_pending_row(sessionmaker: Sm) -> None:
    row_id = await add_row(sessionmaker, channel="email_user", next_attempt_at=NOW + 60)
    async with write_tx(sessionmaker) as s:
        result = await na.cancel(s, row_id, actor="admin:1", now=NOW)
    assert (result.from_status, result.to_status) == ("pending", "cancelled")
    after = await fetch(sessionmaker, row_id)
    assert after.status == "cancelled"
    assert after.next_attempt_at is None
    assert after.last_error == na.CANCEL_NOTE
    assert after.attempts == 0
    # the sender no longer takes it
    async with write_tx(sessionmaker) as s:
        assert await outbox.claim_due(s, NOW + 10_000) == []


async def test_a_cancelled_row_is_never_reopened(sessionmaker: Sm) -> None:
    row_id = await add_row(sessionmaker, status="cancelled")
    for operation in (na.retry, na.cancel, na.mark_checked):
        with pytest.raises(Conflict):
            async with write_tx(sessionmaker) as s:
                await operation(s, row_id, actor="admin:1", now=NOW)
    assert (await fetch(sessionmaker, row_id)).status == "cancelled"


async def test_user_unknown_can_only_be_annotated_never_sent_again(sessionmaker: Sm) -> None:
    row_id = await add_row(
        sessionmaker,
        channel="email_user",
        status="unknown",
        attempts=1,
        last_error="interrupted before the result was recorded; not resent",
    )
    with pytest.raises(Conflict) as refused:
        async with write_tx(sessionmaker) as s:
            await na.retry(s, row_id, actor="admin:1", now=NOW)
    assert "дубль" in refused.value.message
    async with write_tx(sessionmaker) as s:
        result = await na.mark_checked(s, row_id, actor="admin:1", now=NOW)
    assert (result.from_status, result.to_status) == ("unknown", "unknown")
    after = await fetch(sessionmaker, row_id)
    assert after.status == "unknown"
    assert after.last_error is not None
    assert after.last_error.startswith(na.MANUAL_MARK)
    assert "not resent" in after.last_error  # the original text is kept
    assert after.attempts == 1
    # not claimable even much later
    async with write_tx(sessionmaker) as s:
        assert await outbox.claim_due(s, NOW + 10**7) == []
    # a second mark is refused
    with pytest.raises(Conflict):
        async with write_tx(sessionmaker) as s:
            await na.mark_checked(s, row_id, actor="admin:1", now=NOW)
    assert len(await audits(sessionmaker, "notification.mark_checked")) == 1


async def test_user_failed_has_no_action_and_a_reason(sessionmaker: Sm) -> None:
    row_id = await add_row(sessionmaker, channel="tg_user", status="failed", attempts=6)
    for operation in (na.retry, na.cancel, na.mark_checked):
        with pytest.raises(Conflict):
            async with write_tx(sessionmaker) as s:
                await operation(s, row_id, actor="admin:1", now=NOW)
    assert (await fetch(sessionmaker, row_id)).status == "failed"
    assert await audits(sessionmaker) == []


async def test_double_submit_of_retry_changes_once(sessionmaker: Sm) -> None:
    row_id = await add_row(sessionmaker, status="failed", attempts=6)
    async with write_tx(sessionmaker) as s:
        await na.retry(s, row_id, actor="admin:1", now=NOW)
    with pytest.raises(Conflict) as second:
        async with write_tx(sessionmaker) as s:
            await na.retry(s, row_id, actor="admin:1", now=NOW + 1)
    assert "ждёт отправки" in second.value.message
    assert len(await audits(sessionmaker, "notification.retry")) == 1
    assert (await fetch(sessionmaker, row_id)).not_before == NOW


async def test_double_submit_of_cancel_changes_once(sessionmaker: Sm) -> None:
    row_id = await add_row(sessionmaker)
    async with write_tx(sessionmaker) as s:
        await na.cancel(s, row_id, actor="admin:1", now=NOW)
    with pytest.raises(Conflict):
        async with write_tx(sessionmaker) as s:
            await na.cancel(s, row_id, actor="admin:1", now=NOW)
    assert len(await audits(sessionmaker, "notification.cancel")) == 1


async def test_retry_loses_to_a_sender_claim_between_page_and_post(sessionmaker: Sm) -> None:
    """The admin saw ``failed``; by the time of the POST the row was retried and claimed."""
    row_id = await add_row(sessionmaker, status="failed", attempts=6)
    async with write_tx(sessionmaker) as s:
        await na.retry(s, row_id, actor="admin:1", now=NOW)  # first admin tab
    async with write_tx(sessionmaker) as s:
        claimed = await outbox.claim_due(s, NOW)
    assert [n.id for n in claimed] == [row_id]
    with pytest.raises(Conflict) as late:  # second tab, stale page
        async with write_tx(sessionmaker) as s:
            await na.retry(s, row_id, actor="admin:1", now=NOW, expected_status="failed")
    assert "изменилось" in late.value.message
    after = await fetch(sessionmaker, row_id)
    assert after.status == "sending"
    assert len(await audits(sessionmaker, "notification.retry")) == 1


async def test_cancel_loses_to_a_claim_even_without_expected_status(sessionmaker: Sm) -> None:
    row_id = await add_row(sessionmaker)
    async with write_tx(sessionmaker) as s:
        await outbox.claim_due(s, NOW)
    with pytest.raises(Conflict) as late:
        async with write_tx(sessionmaker) as s:
            await na.cancel(s, row_id, actor="admin:1", now=NOW)
    assert "отправляется прямо сейчас" in late.value.message
    assert (await fetch(sessionmaker, row_id)).status == "sending"


async def test_retry_cannot_be_overtaken_by_a_late_sender_failure(sessionmaker: Sm) -> None:
    """A sender that finishes a row the admin already retried must not undo the retry."""
    row_id = await add_row(sessionmaker, status="sending", claimed_at=NOW - 400, attempts=2)
    # recover_stuck turns the abandoned admin row into pending; the admin then retries nothing
    async with write_tx(sessionmaker) as s:
        report = await outbox.recover_stuck(s, NOW)
    assert report.requeued == (row_id,)
    with pytest.raises(Conflict):
        async with write_tx(sessionmaker) as s:
            await na.retry(s, row_id, actor="admin:1", now=NOW)  # pending: nothing to retry
    async with write_tx(sessionmaker) as s:
        assert await outbox.mark_failed(s, row_id, error="late", now=NOW) is None


async def test_expected_status_must_match_exactly(sessionmaker: Sm) -> None:
    row_id = await add_row(sessionmaker, status="failed")
    with pytest.raises(Conflict):
        async with write_tx(sessionmaker) as s:
            await na.retry(s, row_id, actor="admin:1", now=NOW, expected_status="unknown")
    async with write_tx(sessionmaker) as s:
        await na.retry(s, row_id, actor="admin:1", now=NOW, expected_status="failed")
    assert (await fetch(sessionmaker, row_id)).status == "pending"


async def test_unknown_ids_are_not_found(sessionmaker: Sm) -> None:
    for bad in (0, 424242, -1, 2**70):
        with pytest.raises(NotFound):
            async with write_tx(sessionmaker) as s:
                await na.retry(s, bad, actor="admin:1", now=NOW)


async def test_a_conflict_leaves_no_audit_row_and_a_success_one(sessionmaker: Sm) -> None:
    sent = await add_row(sessionmaker, status="sent")
    failed = await add_row(sessionmaker, status="failed")
    with pytest.raises(Conflict):
        async with write_tx(sessionmaker) as s:
            await na.retry(s, sent, actor="admin:1", now=NOW)
    async with write_tx(sessionmaker) as s:
        await na.retry(s, failed, actor="admin:1", now=NOW)
    rows = await audits(sessionmaker)
    assert [r.action for r in rows] == ["notification.retry"]
    assert rows[0].entity_id == failed


async def test_retry_of_the_original_leaves_its_email_copy_alone(sessionmaker: Sm) -> None:
    original = await add_row(sessionmaker, status="failed", attempts=6)
    copy = await add_row(
        sessionmaker,
        channel="email_admin",
        recipient="boss@example.com",
        status="sent",
        attempts=1,
        fallback_for=original,
        dedup_key=f"fb:{original}",
    )
    async with write_tx(sessionmaker) as s:
        await na.retry(s, original, actor="admin:1", now=NOW)
    assert (await fetch(sessionmaker, original)).status == "pending"
    after = await fetch(sessionmaker, copy)
    assert (after.status, after.attempts, after.fallback_for) == ("sent", 1, original)


@pytest.mark.parametrize(
    ("status", "operation"),
    [("failed", na.retry), ("pending", na.cancel)],
)
async def test_the_update_itself_is_a_compare_and_swap(
    sessionmaker: Sm, monkeypatch: pytest.MonkeyPatch, status: str, operation: object
) -> None:
    """The row changes between the read and the UPDATE: the UPDATE must touch nothing."""
    from sqlalchemy import update

    from mtpanel.db.models import Notification

    row_id = await add_row(sessionmaker, status=status)
    real_load = na._load  # type: ignore[attr-defined]

    async def racing_load(session: AsyncSession, notification_id: int) -> Notification:
        row = await real_load(session, notification_id)
        await session.execute(
            update(Notification)
            .where(Notification.id == notification_id)
            .values(status="sending")
            .execution_options(synchronize_session=False)
        )
        return row  # still carries the status it was read with

    monkeypatch.setattr(na, "_load", racing_load)
    with pytest.raises(Conflict) as late:
        async with write_tx(sessionmaker) as s:
            await operation(s, row_id, actor="admin:1", now=NOW)  # type: ignore[operator]
    assert "уже изменилось" in late.value.message
    assert (await fetch(sessionmaker, row_id)).status == status  # the whole transaction rolled back
    assert await audits(sessionmaker) == []
