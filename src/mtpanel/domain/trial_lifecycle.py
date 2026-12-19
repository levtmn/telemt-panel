"""The life of a trial after it was issued (T16): the "trial ended" mail and the deletion.

One pass of :func:`run_lifecycle` (the worker runs it from the reminders loop, every five minutes,
inside its own savepoint so a failure here never stops the reminders):

* **Ended mail.** Once per trial, after its expiry, ``user.trial_ended`` is queued (``dedup_key =
  trialend:<id>``, ``ref_expires_at`` = the trial's expiry, so a renewal cancels it). The ordinary
  ``user.expired`` message is not sent to a trial user (:func:`has_open_trial`): the two would say
  the same thing twice. While user messages are off (every node only observes) nothing is queued
  and nothing is marked, so the mail goes out after the switch.
* **Deletion.** ``delete_after_days`` after the expiry an unpaid trial is deleted: the user becomes
  ``deleted`` through the ordinary path (the reconciler removes it from the nodes), the address is
  erased from the user and from the trial row (the hash stays, so no second trial), and the display
  name falls back to the user name. A trial whose user was renewed to a non-trial plan (or whose
  expiry moved on) is **converted** instead and kept for good.

Nothing here logs an address; actors are ``worker``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Final

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import PlanKind, UserStatus
from mtpanel.db.models import Notification, Plan, Trial, User
from mtpanel.domain import audit
from mtpanel.domain import users as users_domain
from mtpanel.domain.bot_identity import load_bot_link
from mtpanel.domain.trials import FixedClock
from mtpanel.domain.user_notices import (
    TPL_USER_TRIAL_ENDED,
    defer_quiet,
    deliveries_for_user,
    enqueue_to_user,
    has_open_trial,
    load_admin_contact,
    user_context,
    user_messages_allowed,
)

__all__ = ["BATCH_LIMIT", "LifecycleReport", "has_open_trial", "run_lifecycle"]

log = logging.getLogger(__name__)

#: At most this many trials are handled per pass and kind (a backlog drains over several passes).
BATCH_LIMIT: Final = 50
DAY_S: Final = 86400
_ACTOR: Final = "worker"


@dataclass(frozen=True, slots=True)
class LifecycleReport:
    ended_mails: int = 0
    deleted: int = 0
    converted: int = 0


async def _is_paid_now(session: AsyncSession, trial: Trial, user: User | None) -> bool:
    """The user left the trial: another plan kind, or an expiry later than the trial's."""
    if user is None:
        return False
    plan = await session.get(Plan, user.plan_id) if user.plan_id is not None else None
    if plan is not None and plan.kind != PlanKind.TRIAL.value:
        return True
    return user.expires_at is not None and user.expires_at > trial.expires_at


async def run_lifecycle(
    session: AsyncSession, now: int, *, delete_after_days: int, limit: int = BATCH_LIMIT
) -> LifecycleReport:
    """One pass (see the module docstring). The caller commits."""
    ended = await _send_ended_mails(session, now, limit)
    deleted, converted = await _delete_unpaid(session, now, delete_after_days, limit)
    return LifecycleReport(ended_mails=ended, deleted=deleted, converted=converted)


async def _send_ended_mails(session: AsyncSession, now: int, limit: int) -> int:
    due = (
        await session.scalars(
            select(Trial)
            .where(
                Trial.ended_mail_at.is_(None),
                Trial.converted_at.is_(None),
                Trial.deleted_at.is_(None),
                Trial.user_id.is_not(None),
                Trial.expires_at <= now,
            )
            .order_by(Trial.expires_at, Trial.id)
            .limit(limit)
        )
    ).all()
    if not due or not await user_messages_allowed(session):
        return 0
    contact = await load_admin_contact(session)
    bot_link = await load_bot_link(session)
    sent = 0
    for trial in due:
        user = await session.get(User, trial.user_id, populate_existing=True)
        trial.ended_mail_at = now
        if (
            user is None
            or user.is_system
            or user.status != UserStatus.ACTIVE.value
            or await _is_paid_now(session, trial, user)
        ):
            continue
        deliveries = deliveries_for_user(user)
        context = user_context(
            username=user.username,
            display_name=user.display_name,
            expires_at=trial.expires_at,
            now=now,
            admin_contact=contact,
            bot_link=bot_link,
        )
        rows = await enqueue_to_user(
            session,
            user,
            deliveries,
            base_key=f"trialend:{trial.id}",
            template_key=TPL_USER_TRIAL_ENDED,
            context=context,
            not_before=defer_quiet(now),
            ref_expires_at=trial.expires_at,
            now=now,
        )
        sent += int(any(row.status != "suppressed" for row in rows))
    await session.flush()
    return sent


async def _scrub_journal(session: AsyncSession, user_id: int, now: int) -> None:
    """The message journal must not keep the address of a deleted trial.

    Messages still waiting for the user are cancelled (the user is gone: the sender would refuse
    them anyway); then every e-mail row of the user loses its recipient. A row being sent right now
    is left for the next pass of the sender (it ends as sent or failed on its own).
    """
    mine = (Notification.user_id == user_id, Notification.channel == "email_user")
    await session.execute(
        update(Notification)
        .where(*mine, Notification.status == "pending")
        .values(status="cancelled", last_error="the trial user was deleted")
    )
    await session.execute(
        update(Notification).where(*mine, Notification.status != "sending").values(recipient="")
    )


async def _delete_unpaid(
    session: AsyncSession, now: int, delete_after_days: int, limit: int
) -> tuple[int, int]:
    due = (
        await session.scalars(
            select(Trial)
            .where(
                Trial.converted_at.is_(None),
                Trial.deleted_at.is_(None),
                Trial.expires_at <= now - delete_after_days * DAY_S,
            )
            .order_by(Trial.expires_at, Trial.id)
            .limit(limit)
        )
    ).all()
    deleted = converted = 0
    clock = FixedClock(now)
    for trial in due:
        user = (
            await session.get(User, trial.user_id, populate_existing=True)
            if trial.user_id is not None
            else None
        )
        if await _is_paid_now(session, trial, user):
            trial.converted_at = now
            converted += 1
            continue
        if user is not None and not user.is_system and user.status != UserStatus.DELETED.value:
            await users_domain.soft_delete_user(session, user.id, actor=_ACTOR, clock=clock)
        if user is not None and not user.is_system:
            user.email = None
            user.display_name = user.username
            user.notify_email = False
        trial.email = None
        trial.deleted_at = now
        deleted += 1
        if user is not None and not user.is_system:
            await _scrub_journal(session, user.id, now)
        await audit.record(
            session,
            actor=_ACTOR,
            action="trial.delete",
            entity_type="trial",
            entity_id=trial.id,
            summary=f"Удалён неоплаченный пробный доступ №{trial.id} (адрес стёрт)",
            diff={"trial_id": trial.id, "user_id": trial.user_id},
            now=now,
        )
    await session.flush()
    return deleted, converted
