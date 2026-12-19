"""The outbox state machine: claim, results, retry arithmetic, recovery, concurrency."""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.domain import outbox
from mtpanel.domain.outbox import (
    MAX_ATTEMPTS,
    RETRY_DELAYS_S,
    STUCK_AFTER_S,
    claim_due,
    mark_cancelled,
    mark_failed,
    mark_sent,
    recover_stuck,
)
from tests.unit.test_outbox_support import (
    FAKE_SECRET,
    FAKE_TOKEN,
    T0,
    add_alert,
    add_row,
    all_rows,
    fetch,
)

# --- constants of the design -------------------------------------------------------------------


def test_retry_delays_are_one_five_fifteen_minutes_one_three_hours() -> None:
    assert RETRY_DELAYS_S == (60, 300, 900, 3600, 10800)
    assert RETRY_DELAYS_S == (1 * 60, 5 * 60, 15 * 60, 1 * 3600, 3 * 3600)
    assert MAX_ATTEMPTS == 6  # "after 6 attempts -> failed"
    assert STUCK_AFTER_S == 300  # "stuck for more than 5 minutes"
    assert outbox.CLAIM_LIMIT == 20  # "claims up to 20 records"


# --- claim_due --------------------------------------------------------------------------------


async def test_claim_moves_pending_to_sending(session: AsyncSession) -> None:
    row = await add_row(session)
    claimed = await claim_due(session, T0)
    assert [c.id for c in claimed] == [row.id]
    fresh = await fetch(session, row.id)
    assert fresh.status == "sending"
    assert fresh.claimed_at == T0
    assert fresh.attempts == 0  # a claim is not an attempt


async def test_claim_boundaries_not_before_and_next_attempt(session: AsyncSession) -> None:
    due_now = await add_row(session, not_before=T0)
    await add_row(session, not_before=T0 + 1)  # one second early
    retry_due = await add_row(session, not_before=T0 - 600, next_attempt_at=T0)
    await add_row(session, not_before=T0 - 600, next_attempt_at=T0 + 1)
    claimed = await claim_due(session, T0)
    assert {c.id for c in claimed} == {due_now.id, retry_due.id}


async def test_only_pending_rows_are_claimed(session: AsyncSession) -> None:
    for status in ("sending", "sent", "failed", "cancelled", "suppressed", "unknown"):
        await add_row(session, status=status)
    pending = await add_row(session)
    assert [c.id for c in await claim_due(session, T0)] == [pending.id]


async def test_claim_order_is_priority_then_not_before_then_id(session: AsyncSession) -> None:
    a = await add_row(session, priority=5, not_before=T0 - 10)
    b = await add_row(session, priority=1, not_before=T0 - 5)
    c = await add_row(session, priority=1, not_before=T0 - 5)
    d = await add_row(session, priority=1, not_before=T0 - 20)
    e = await add_row(session, priority=9, not_before=T0 - 999)
    f = await add_row(session, priority=0, not_before=T0)
    claimed = await claim_due(session, T0)
    assert [x.id for x in claimed] == [f.id, d.id, b.id, c.id, a.id, e.id]


async def test_claim_respects_the_limit_and_takes_the_most_urgent(session: AsyncSession) -> None:
    low = [await add_row(session, priority=9) for _ in range(3)]
    high = [await add_row(session, priority=1) for _ in range(2)]
    first = await claim_due(session, T0, limit=3)
    assert [x.id for x in first] == [high[0].id, high[1].id, low[0].id]
    second = await claim_due(session, T0, limit=10)
    assert [x.id for x in second] == [low[1].id, low[2].id]
    assert await claim_due(session, T0) == []


async def test_the_default_limit_is_twenty(session: AsyncSession) -> None:
    for _ in range(25):
        await add_row(session)
    assert len(await claim_due(session, T0)) == 20
    assert len(await claim_due(session, T0)) == 5


@pytest.mark.parametrize("limit", [0, -1, -100])
async def test_a_non_positive_limit_claims_nothing(session: AsyncSession, limit: int) -> None:
    row = await add_row(session)
    assert await claim_due(session, T0, limit=limit) == []
    assert (await fetch(session, row.id)).status == "pending"


async def test_claiming_twice_does_not_reclaim(session: AsyncSession) -> None:
    await add_row(session)
    assert len(await claim_due(session, T0)) == 1
    assert await claim_due(session, T0) == []
    assert await claim_due(session, T0 + 1000) == []  # sending rows are not pending


async def test_claimed_rows_are_refreshed_in_the_identity_map(session: AsyncSession) -> None:
    row = await add_row(session)
    stale = await session.get(type(row), row.id)  # already in the identity map as 'pending'
    assert stale is not None
    assert stale.status == "pending"
    claimed = await claim_due(session, T0)
    assert claimed[0].status == "sending"
    assert stale.status == "sending"  # the same object, refreshed


async def test_concurrent_claims_never_overlap(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with write_tx(sessionmaker) as s:
        ids = {(await add_row(s, priority=i % 3)).id for i in range(50)}

    async def claimer() -> list[int]:
        async with write_tx(sessionmaker) as s:
            return [n.id for n in await claim_due(s, T0, limit=20)]

    batches = await asyncio.gather(*(claimer() for _ in range(5)))
    flat = [i for batch in batches for i in batch]
    assert len(flat) == len(set(flat)) == 50  # each row exactly once
    assert set(flat) == ids
    assert sorted(len(b) for b in batches) == [0, 0, 10, 20, 20]
    async with read_session(sessionmaker) as s:
        assert {n.status for n in await all_rows(s)} == {"sending"}


async def test_concurrent_claims_on_plain_sessions_do_not_overlap(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    # A session used without write_tx also begins immediately (see db/engine.py), so the claim
    # is atomic for any caller.
    async with write_tx(sessionmaker) as s:
        for _ in range(30):
            await add_row(s)

    async def claimer() -> list[int]:
        async with sessionmaker() as s:
            got = [n.id for n in await claim_due(s, T0, limit=7)]
            await s.commit()
            return got

    batches = await asyncio.gather(*(claimer() for _ in range(8)))
    flat = [i for batch in batches for i in batch]
    assert len(flat) == len(set(flat)) == 30


# --- mark_sent ---------------------------------------------------------------------------------


async def test_mark_sent_records_the_delivery(session: AsyncSession) -> None:
    row = await add_row(session, status="sending", claimed_at=T0)
    assert await mark_sent(session, row.id, provider_msg_id="4242", now=T0 + 7) is True
    fresh = await fetch(session, row.id)
    assert fresh.status == "sent"
    assert fresh.sent_at == T0 + 7
    assert fresh.provider_msg_id == "4242"
    assert fresh.attempts == 1
    assert fresh.next_attempt_at is None


async def test_mark_sent_accepts_the_object_and_none_as_provider_id(session: AsyncSession) -> None:
    row = await add_row(session, status="sending")
    assert await mark_sent(session, row, provider_msg_id=None, now=T0) is True
    assert (await fetch(session, row.id)).provider_msg_id is None


async def test_mark_sent_counts_earlier_failed_attempts(session: AsyncSession) -> None:
    row = await add_row(session, status="sending", attempts=2)
    await mark_sent(session, row.id, provider_msg_id="1", now=T0)
    assert (await fetch(session, row.id)).attempts == 3


@pytest.mark.parametrize("status", ["sending", "pending", "unknown"])
async def test_mark_sent_accepts_these_states(session: AsyncSession, status: str) -> None:
    # pending/unknown: a recovered row whose original send completed late. Delivery is a fact.
    row = await add_row(session, status=status)
    assert await mark_sent(session, row.id, provider_msg_id="9", now=T0) is True
    assert (await fetch(session, row.id)).status == "sent"


@pytest.mark.parametrize("status", ["sent", "failed", "cancelled", "suppressed"])
async def test_mark_sent_refuses_final_states(session: AsyncSession, status: str) -> None:
    row = await add_row(session, status=status)
    assert await mark_sent(session, row.id, provider_msg_id="9", now=T0) is False
    assert (await fetch(session, row.id)).status == status


async def test_mark_sent_unknown_row(session: AsyncSession) -> None:
    assert await mark_sent(session, 424242, provider_msg_id="1", now=T0) is False


async def test_the_provider_id_is_truncated(session: AsyncSession) -> None:
    row = await add_row(session, status="sending")
    await mark_sent(session, row.id, provider_msg_id="m" * 400, now=T0)
    assert len((await fetch(session, row.id)).provider_msg_id or "") == 255


async def test_a_sent_alert_fired_message_records_its_provider_id_on_the_alert(
    session: AsyncSession,
) -> None:
    alert = await add_alert(session)
    row = await add_row(
        session, status="sending", template_key="admin.alert_fired", alert_id=alert.id
    )
    await mark_sent(session, row.id, provider_msg_id="777", now=T0)
    await session.refresh(alert)
    assert alert.tg_message_id == "777"


@pytest.mark.parametrize(
    ("channel", "template", "has_alert", "has_id"),
    [
        ("email_admin", "admin.alert_fired", True, True),  # e-mail ids are Message-IDs
        ("tg_admin", "admin.alert_resolved", True, True),
        ("tg_admin", "admin.alert_repeat", True, True),
        ("tg_admin", "admin.digest", True, True),
        ("tg_admin", "admin.alert_fired", False, True),  # no alert to update
        ("tg_admin", "admin.alert_fired", True, False),  # nothing to store
    ],
)
async def test_only_a_telegram_fire_message_updates_the_alert(
    session: AsyncSession, channel: str, template: str, has_alert: bool, has_id: bool
) -> None:
    alert = await add_alert(session)
    row = await add_row(
        session,
        status="sending",
        channel=channel,
        template_key=template,
        alert_id=alert.id if has_alert else None,
    )
    await mark_sent(session, row.id, provider_msg_id="777" if has_id else None, now=T0)
    await session.refresh(alert)
    assert alert.tg_message_id is None


async def test_a_missing_alert_does_not_break_mark_sent(session: AsyncSession) -> None:
    row = await add_row(session, status="sending", template_key="admin.alert_fired", alert_id=999)
    assert await mark_sent(session, row.id, provider_msg_id="1", now=T0) is True


# --- mark_failed: retry arithmetic -------------------------------------------------------------


@pytest.mark.parametrize(
    ("failed_before", "status", "delay"),
    [
        (0, "pending", 60),
        (1, "pending", 300),
        (2, "pending", 900),
        (3, "pending", 3600),
        (4, "pending", 10800),
        (5, "failed", None),
        (6, "failed", None),
        (50, "failed", None),
    ],
)
async def test_transient_failures_follow_the_schedule(
    session: AsyncSession, failed_before: int, status: str, delay: int | None
) -> None:
    row = await add_row(session, status="sending", attempts=failed_before)
    outcome = await mark_failed(session, row.id, error="boom", now=T0)
    assert outcome is not None
    assert outcome.status == status
    assert outcome.attempts == failed_before + 1
    fresh = await fetch(session, row.id)
    assert fresh.status == status
    assert fresh.attempts == failed_before + 1
    assert fresh.last_error == "boom"
    if delay is None:
        assert fresh.next_attempt_at is None
        assert outcome.next_attempt_at is None
    else:
        assert fresh.next_attempt_at == T0 + delay
        assert outcome.next_attempt_at == T0 + delay


async def test_a_permanent_error_is_final_at_once(session: AsyncSession) -> None:
    row = await add_row(session, status="sending")
    outcome = await mark_failed(session, row.id, error="bot blocked", kind="permanent", now=T0)
    assert outcome is not None
    assert outcome.status == "failed"
    fresh = await fetch(session, row.id)
    assert fresh.status == "failed"
    assert fresh.attempts == 1
    assert fresh.next_attempt_at is None


@pytest.mark.parametrize(
    ("retry_after", "attempts_before", "expected_delay"),
    [
        (None, 0, 60),
        (0, 0, 60),
        (30, 0, 60),  # shorter than the schedule: the schedule wins
        (60, 0, 60),
        (61, 0, 61),
        (120, 0, 120),
        (3600, 0, 3600),
        (7200, 1, 7200),
        (100, 1, 300),
    ],
)
async def test_rate_limited_waits_at_least_retry_after(
    session: AsyncSession, retry_after: int | None, attempts_before: int, expected_delay: int
) -> None:
    row = await add_row(session, status="sending", attempts=attempts_before)
    await mark_failed(
        session, row.id, error="429", kind="rate_limited", retry_after=retry_after, now=T0
    )
    assert (await fetch(session, row.id)).next_attempt_at == T0 + expected_delay


async def test_retry_after_is_ignored_for_other_kinds(session: AsyncSession) -> None:
    row = await add_row(session, status="sending")
    await mark_failed(session, row.id, error="x", kind="transient", retry_after=5000, now=T0)
    assert (await fetch(session, row.id)).next_attempt_at == T0 + 60


@pytest.mark.parametrize(
    "status", ["pending", "sent", "failed", "cancelled", "unknown", "suppressed"]
)
async def test_mark_failed_only_touches_sending_rows(session: AsyncSession, status: str) -> None:
    row = await add_row(session, status=status, attempts=1)
    assert await mark_failed(session, row.id, error="x", now=T0) is None
    fresh = await fetch(session, row.id)
    assert (fresh.status, fresh.attempts, fresh.last_error) == (status, 1, None)


async def test_mark_failed_unknown_row(session: AsyncSession) -> None:
    assert await mark_failed(session, 424242, error="x", now=T0) is None


async def test_the_stored_error_is_scrubbed_and_bounded(session: AsyncSession) -> None:
    row = await add_row(session, status="sending")
    await mark_failed(
        session,
        row.id,
        error=f"POST /bot{FAKE_TOKEN}/sendMessage failed\nlink ee{FAKE_SECRET}\n" + "x" * 1000,
        now=T0,
    )
    stored = (await fetch(session, row.id)).last_error or ""
    assert FAKE_TOKEN not in stored
    assert FAKE_TOKEN.split(":")[1] not in stored
    assert FAKE_SECRET not in stored
    assert "\n" not in stored
    assert len(stored) <= 500


async def test_the_stored_error_limit_is_exactly_500_characters(session: AsyncSession) -> None:
    exact = await add_row(session, status="sending")
    await mark_failed(session, exact.id, error="x" * 500, now=T0)
    assert (await fetch(session, exact.id)).last_error == "x" * 500
    over = await add_row(session, status="sending")
    await mark_failed(session, over.id, error="x" * 501, now=T0)
    assert (await fetch(session, over.id)).last_error == "x" * 499 + "…"


async def test_the_full_retry_timeline_with_a_clock(session: AsyncSession) -> None:
    row = await add_row(session)
    now = T0
    attempt_times: list[int] = []
    for _ in range(10):
        claimed = await claim_due(session, now)
        if claimed:
            attempt_times.append(now)
            await mark_failed(session, claimed[0].id, error="down", now=now)
        fresh = await fetch(session, row.id)
        if fresh.status == "failed":
            break
        assert fresh.next_attempt_at is not None
        # Nothing is claimed one second before the next attempt is due.
        assert await claim_due(session, fresh.next_attempt_at - 1) == []
        now = fresh.next_attempt_at
    offsets = [t - T0 for t in attempt_times]
    assert offsets == [0, 60, 360, 1260, 4860, 15660]  # cumulative 1m, 5m, 15m, 1h, 3h
    assert (await fetch(session, row.id)).status == "failed"
    assert (await fetch(session, row.id)).attempts == 6


# --- mark_cancelled ----------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["sending", "pending"])
async def test_mark_cancelled(session: AsyncSession, status: str) -> None:
    row = await add_row(session, status=status, next_attempt_at=T0 + 5)
    assert await mark_cancelled(session, row.id, reason="the user was renewed", now=T0) is True
    fresh = await fetch(session, row.id)
    assert fresh.status == "cancelled"
    assert fresh.last_error == "the user was renewed"
    assert fresh.next_attempt_at is None
    assert fresh.attempts == 0  # no attempt was made


@pytest.mark.parametrize("status", ["sent", "failed", "cancelled", "unknown", "suppressed"])
async def test_mark_cancelled_refuses_other_states(session: AsyncSession, status: str) -> None:
    row = await add_row(session, status=status)
    assert await mark_cancelled(session, row.id, reason="x", now=T0) is False
    assert (await fetch(session, row.id)).status == status


async def test_a_cancelled_row_is_never_claimed(session: AsyncSession) -> None:
    row = await add_row(session)
    await mark_cancelled(session, row.id, reason="x", now=T0)
    assert await claim_due(session, T0 + 10**6) == []


# --- recover_stuck -----------------------------------------------------------------------------


async def test_the_five_minute_boundary(session: AsyncSession) -> None:
    fresh = await add_row(session, status="sending", claimed_at=T0 - STUCK_AFTER_S)  # exactly 300 s
    stuck = await add_row(session, status="sending", claimed_at=T0 - STUCK_AFTER_S - 1)
    report = await recover_stuck(session, T0)
    assert report.requeued == (stuck.id,)
    assert (await fetch(session, fresh.id)).status == "sending"
    assert (await fetch(session, stuck.id)).status == "pending"


@pytest.mark.parametrize("channel", ["tg_admin", "email_admin"])
async def test_admin_channels_go_back_to_pending(session: AsyncSession, channel: str) -> None:
    row = await add_row(
        session, channel=channel, status="sending", claimed_at=T0 - 1000, attempts=1
    )
    report = await recover_stuck(session, T0)
    assert (report.requeued, report.unknown, report.failed) == ((row.id,), (), ())
    fresh = await fetch(session, row.id)
    assert fresh.status == "pending"
    assert fresh.attempts == 2  # the interrupted attempt counts
    assert fresh.next_attempt_at is None  # due again at once
    assert fresh.last_error is not None
    assert "will be resent" in fresh.last_error


@pytest.mark.parametrize("channel", ["email_user", "tg_user"])
async def test_user_channels_become_unknown_and_are_not_resent(
    session: AsyncSession, channel: str
) -> None:
    row = await add_row(
        session, channel=channel, status="sending", claimed_at=T0 - 1000, attempts=1
    )
    report = await recover_stuck(session, T0)
    assert (report.requeued, report.unknown, report.failed) == ((), (row.id,), ())
    fresh = await fetch(session, row.id)
    assert fresh.status == "unknown"
    assert fresh.attempts == 1  # unchanged
    assert fresh.last_error is not None
    assert "not resent" in fresh.last_error
    assert await claim_due(session, T0 + 10**6) == []


async def test_an_admin_row_with_exhausted_attempts_fails_instead_of_looping(
    session: AsyncSession,
) -> None:
    row = await add_row(session, status="sending", claimed_at=T0 - 1000, attempts=MAX_ATTEMPTS - 1)
    report = await recover_stuck(session, T0)
    assert report.failed == (row.id,)
    fresh = await fetch(session, row.id)
    assert fresh.status == "failed"
    assert fresh.attempts == MAX_ATTEMPTS
    # One attempt fewer still gets another chance.
    other = await add_row(
        session, status="sending", claimed_at=T0 - 1000, attempts=MAX_ATTEMPTS - 2
    )
    assert (await recover_stuck(session, T0)).requeued == (other.id,)


async def test_a_sending_row_without_claimed_at_is_recovered(session: AsyncSession) -> None:
    row = await add_row(session, status="sending", claimed_at=None)
    assert (await recover_stuck(session, T0)).requeued == (row.id,)


@pytest.mark.parametrize(
    "status", ["pending", "sent", "failed", "cancelled", "suppressed", "unknown"]
)
async def test_recovery_touches_only_sending_rows(session: AsyncSession, status: str) -> None:
    row = await add_row(session, status=status, claimed_at=T0 - 10**6, attempts=1)
    report = await recover_stuck(session, T0)
    assert report == outbox.RecoveryReport()
    fresh = await fetch(session, row.id)
    assert (fresh.status, fresh.attempts) == (status, 1)


async def test_recovery_with_nothing_to_do(session: AsyncSession) -> None:
    assert await recover_stuck(session, T0) == outbox.RecoveryReport((), (), ())


async def test_a_recovered_admin_row_is_claimed_and_sent_again(session: AsyncSession) -> None:
    row = await add_row(session, status="sending", claimed_at=T0 - 1000)
    await recover_stuck(session, T0)
    claimed = await claim_due(session, T0)
    assert [c.id for c in claimed] == [row.id]


async def test_a_late_success_of_a_recovered_row_is_recorded(session: AsyncSession) -> None:
    row = await add_row(session, status="sending", claimed_at=T0 - 1000)
    await recover_stuck(session, T0)
    assert (await fetch(session, row.id)).status == "pending"
    assert await mark_sent(session, row.id, provider_msg_id="5", now=T0 + 1) is True
    assert await claim_due(session, T0 + 10) == []  # no duplicate
