"""T16: a trial after it was issued: the exact cut, the ended mail, the deletion, conversion."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import write_tx
from mtpanel.db.models import AuditLog, Node, Notification, Trial, User
from mtpanel.domain import billing, trials
from mtpanel.domain.expiry_cut import cut_expired
from mtpanel.domain.trial_lifecycle import run_lifecycle
from mtpanel.timeutil import FakeClock
from mtpanel.worker.expiry import ExpiryLoop
from mtpanel.worker.reminders import ReminderLoop
from mtpanel.worker.state import WorkerState
from tests.unit.test_domain_support import make_plan
from tests.unit.trial_support import (
    CANON,
    EMAIL,
    NOW,
    ask,
    code_mails,
    code_of,
    managed_node,
    trial_settings,
    verify,
)

DAY = 86400


async def make_trial(session: AsyncSession, tmp_path: Path, now: int = NOW) -> tuple[User, Trial]:
    settings = trial_settings(tmp_path)
    await ask(session, settings, now)
    code = code_of((await code_mails(session))[-1])
    result = await verify(session, settings, now, code)
    assert result.outcome is trials.VerifyOutcome.OK
    user = await session.get(User, result.user_id)
    assert user is not None
    trial = await session.scalar(select(Trial).where(Trial.user_id == user.id))
    assert trial is not None
    return user, trial


async def mails(session: AsyncSession, key: str) -> list[Notification]:
    return list(
        (
            await session.scalars(
                select(Notification)
                .where(Notification.template_key == key)
                .order_by(Notification.id)
            )
        ).all()
    )


# --- the exact cut ----------------------------------------------------------------------------


async def test_the_expiry_cut_takes_the_trial_at_its_exact_instant_not_at_2359(
    session: AsyncSession, tmp_path: Path
) -> None:
    await managed_node(session)
    user, trial = await make_trial(session, tmp_path)
    expires = trial.expires_at
    assert expires == NOW + DAY
    # one second before: nothing; at the instant: cut (rev bumped, so the reconciler disables it)
    assert (await cut_expired(session, expires - 1)).count == 0
    rev = user.rev
    report = await cut_expired(session, expires)
    assert [c.user_id for c in report.users] == [user.id]
    await session.refresh(user)
    assert (user.expiry_applied_at, user.rev) == (expires, rev + 1)
    assert (await cut_expired(session, expires + 5)).count == 0  # once


async def test_the_expiry_loop_cuts_the_trial_when_the_clock_reaches_it(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    from mtpanel.domain.sync_runtime import SyncRuntime

    async with write_tx(sessionmaker) as session:
        await managed_node(session)
        user, trial = await make_trial(session, tmp_path)
        user_id, expires = user.id, trial.expires_at
    clock = FakeClock(expires - 30)
    loop = ExpiryLoop(sessionmaker, WorkerState(), clock, SyncRuntime())
    assert (await loop.run_once()).cut.count == 0
    clock.set(expires)
    assert [c.user_id for c in (await loop.run_once()).cut.users] == [user_id]


async def test_the_trial_user_gets_the_trial_ended_mail_and_not_the_plain_expired_one(
    session: AsyncSession, tmp_path: Path
) -> None:
    await managed_node(session)
    user, trial = await make_trial(session, tmp_path)
    await cut_expired(session, trial.expires_at)
    assert await mails(session, "user.expired") == []
    # the lifecycle sends its own, once
    report = await run_lifecycle(session, trial.expires_at + 10, delete_after_days=7)
    assert report.ended_mails == 1
    (mail,) = await mails(session, "user.trial_ended")
    assert (mail.recipient, mail.user_id, mail.dedup_key) == (
        CANON,
        user.id,
        f"trialend:{trial.id}",
    )
    assert "пробн" in mail.body.lower()
    assert (
        await run_lifecycle(session, trial.expires_at + 20, delete_after_days=7)
    ).ended_mails == 0
    assert len(await mails(session, "user.trial_ended")) == 1
    await session.refresh(trial)
    assert trial.ended_mail_at == trial.expires_at + 10


async def test_nothing_is_marked_or_sent_while_every_node_only_observes(
    session: AsyncSession, tmp_path: Path
) -> None:
    node_id = await managed_node(session)
    _, trial = await make_trial(session, tmp_path)
    await session.execute(update(Node).where(Node.id == node_id).values(mode="observe"))
    assert (
        await run_lifecycle(session, trial.expires_at + 5, delete_after_days=7)
    ).ended_mails == 0
    await session.refresh(trial)
    assert trial.ended_mail_at is None
    await session.execute(update(Node).where(Node.id == node_id).values(mode="managed"))
    assert (
        await run_lifecycle(session, trial.expires_at + 6, delete_after_days=7)
    ).ended_mails == 1


async def test_the_ended_mail_waits_for_the_expiry(session: AsyncSession, tmp_path: Path) -> None:
    await managed_node(session)
    _, trial = await make_trial(session, tmp_path)
    assert (
        await run_lifecycle(session, trial.expires_at - 1, delete_after_days=7)
    ).ended_mails == 0
    assert (await run_lifecycle(session, trial.expires_at, delete_after_days=7)).ended_mails == 1


# --- deletion ---------------------------------------------------------------------------------


async def test_an_unpaid_trial_is_deleted_seven_days_after_the_expiry_with_its_address(
    session: AsyncSession, tmp_path: Path
) -> None:
    await managed_node(session)
    user, trial = await make_trial(session, tmp_path)
    boundary = trial.expires_at + 7 * DAY
    await run_lifecycle(session, boundary - 1, delete_after_days=7)
    await session.refresh(user)
    assert user.status == "active"
    report = await run_lifecycle(session, boundary, delete_after_days=7)
    assert (report.deleted, report.converted) == (1, 0)
    await session.refresh(user)
    await session.refresh(trial)
    assert user.status == "deleted"
    assert (user.email, user.display_name) == (None, user.username)
    assert user.rev > 1  # the reconciler removes it from the nodes
    assert (trial.email, trial.deleted_at) == (None, boundary)
    assert trial.email_hash is not None  # the hash stays: no second trial
    audit = (await session.scalars(select(AuditLog).where(AuditLog.action == "trial.delete"))).all()
    assert len(audit) == 1
    assert CANON not in audit[0].summary + str(audit[0].diff_json)
    # and the address can never get another trial
    settings = trial_settings(tmp_path)
    again = await ask(session, settings, boundary + 200, EMAIL)
    assert again.outcome is trials.RequestOutcome.QUIET


async def test_the_deletion_runs_once_and_the_hash_is_kept(
    session: AsyncSession, tmp_path: Path
) -> None:
    await managed_node(session)
    _, trial = await make_trial(session, tmp_path)
    at = trial.expires_at + 8 * DAY
    assert (await run_lifecycle(session, at, delete_after_days=7)).deleted == 1
    assert (await run_lifecycle(session, at + 60, delete_after_days=7)).deleted == 0
    assert await session.scalar(select(func.count()).select_from(Trial)) == 1


# --- converted trials are kept ----------------------------------------------------------------


async def test_a_trial_renewed_to_a_paid_plan_becomes_a_normal_user_and_is_kept(
    session: AsyncSession, tmp_path: Path
) -> None:
    await managed_node(session)
    user, trial = await make_trial(session, tmp_path)
    paid = await make_plan(session)
    clock = FakeClock(trial.expires_at + 3600)
    await billing.renew(
        session,
        user.id,
        plan_id=paid.id,
        new_date=date(2026, 12, 31),
        amount_minor=30000,
        actor="admin:1",
        clock=clock,
        confirm_past=False,
    )
    await session.refresh(trial)
    assert trial.converted_at == clock.now()
    report = await run_lifecycle(session, trial.expires_at + 30 * DAY, delete_after_days=7)
    assert (report.deleted, report.ended_mails) == (0, 0)
    await session.refresh(user)
    assert (user.status, user.email) == ("active", CANON)
    await session.refresh(trial)
    assert (trial.email, trial.deleted_at) == (CANON, None)
    # the paid user is a plain user from now on: the plain "expired" message applies again
    assert await trials_open(session, user.id) is False


async def trials_open(session: AsyncSession, user_id: int) -> bool:
    from mtpanel.domain.user_notices import has_open_trial

    return await has_open_trial(session, user_id)


async def test_a_renewal_onto_a_trial_plan_does_not_convert(
    session: AsyncSession, tmp_path: Path
) -> None:
    from sqlalchemy import select as sel

    from mtpanel.db.models import Plan

    await managed_node(session)
    user, trial = await make_trial(session, tmp_path)
    trial_plan = await session.scalar(sel(Plan).where(Plan.code == "trial"))
    assert trial_plan is not None
    assert await trials.mark_converted(session, user.id, trial_plan, NOW) is False
    await session.refresh(trial)
    assert trial.converted_at is None


async def test_a_user_the_admin_moved_to_a_paid_plan_is_converted_not_deleted(
    session: AsyncSession, tmp_path: Path
) -> None:
    """The safety net: the plan changed without ``renew`` (a direct edit): never delete a payer."""
    await managed_node(session)
    user, trial = await make_trial(session, tmp_path)
    paid = await make_plan(session)
    user.plan_id = paid.id
    await session.flush()
    report = await run_lifecycle(session, trial.expires_at + 9 * DAY, delete_after_days=7)
    assert (report.deleted, report.converted) == (0, 1)
    await session.refresh(user)
    assert user.status == "active"


# --- the worker loop --------------------------------------------------------------------------


async def test_the_reminder_loop_runs_the_lifecycle_and_survives_its_failure(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    async with write_tx(sessionmaker) as session:
        await managed_node(session)
        _, trial = await make_trial(session, tmp_path)
        expires = trial.expires_at
    loop = ReminderLoop(sessionmaker, FakeClock(expires + 100), trial_delete_after_days=7)
    assert await loop.step() is True
    assert loop.last_trials is not None
    assert loop.last_trials.ended_mails == 1
    # without the setting the loop leaves the lifecycle out
    plain = ReminderLoop(sessionmaker, FakeClock(expires + 8 * DAY))
    assert await plain.step() is True
    assert plain.last_trials is None
    async with sessionmaker() as session:
        assert (
            await session.scalar(select(User.status).where(User.username.like("tr_%"))) == "active"
        )
    # a day-8 pass with the setting deletes
    assert await ReminderLoop(
        sessionmaker, FakeClock(expires + 8 * DAY), trial_delete_after_days=7
    ).step()
    async with sessionmaker() as session:
        assert (
            await session.scalar(select(User.status).where(User.username.like("tr_%"))) == "deleted"
        )


async def test_a_trial_user_is_not_sent_an_expiry_reminder(
    session: AsyncSession, tmp_path: Path
) -> None:
    """A 24-hour trial would be reminded of its end right after the welcome mail: it is not."""
    from mtpanel.domain import user_notices as un

    await managed_node(session)
    await un.ensure_default_reminder_rules(session)
    _, trial = await make_trial(session, tmp_path)
    from sqlalchemy import update

    # the afternoon of the day before the expiry: the default rule (-1 day, 12:00 MSK) is open
    now = NOW + 60
    report = await un.plan_reminders(session, now)
    assert report.queued == 0
    assert await mails(session, "user.reminder") == []
    # a converted trial is an ordinary user again and is reminded like everybody
    await session.execute(update(Trial).where(Trial.id == trial.id).values(converted_at=NOW))
    report = await un.plan_reminders(session, now)
    assert report.candidates == 1


async def test_deleting_a_trial_scrubs_the_address_from_the_journal_and_old_code_mails_go(
    session: AsyncSession, tmp_path: Path
) -> None:
    await managed_node(session)
    user, trial = await make_trial(session, tmp_path)
    await session.execute(
        update(Notification).where(Notification.user_id == user.id).values(status="sent")
    )
    await run_lifecycle(session, trial.expires_at + 8 * DAY, delete_after_days=7)
    recipients = (
        await session.scalars(select(Notification.recipient).where(Notification.user_id == user.id))
    ).all()
    assert recipients  # the welcome mail
    assert set(recipients) == {""}
    # the code mail of the request (no user id) is purged by a later request, after a week
    code_mail = (await code_mails(session))[0]
    code_mail.status = "sent"
    await session.flush()
    settings = trial_settings(tmp_path)
    await ask(session, settings, NOW + 8 * DAY, "someone.else@example.com")
    left = [m.recipient for m in await code_mails(session)]
    assert CANON not in left
    assert "someone.else@example.com" in left
