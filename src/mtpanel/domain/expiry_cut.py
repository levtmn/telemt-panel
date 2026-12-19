"""The hard cut at expiry: the database part (design 7.4).

:func:`cut_expired` is the ``UPDATE ... RETURNING`` of design 7.4 plus everything that must commit
with it. It runs inside the caller's ``BEGIN IMMEDIATE`` (``write_tx``) and never commits::

    UPDATE users SET rev = rev + 1, expiry_applied_at = expires_at, updated_at = :now
    WHERE status = 'active' AND is_system = 0 AND expires_at IS NOT NULL AND expires_at <= :now
      AND (expiry_applied_at IS NULL OR expiry_applied_at <> expires_at)
    RETURNING id, expires_at;

Why this is safe
----------------
* **Exactly once per distinct expiry.** The row stops matching as soon as ``expiry_applied_at``
  equals ``expires_at``; the ``rev`` bump makes the reconciler (which computes the desired state
  from ``expires_at <= now`` as ``enabled=false``) push the disable to every node.
* **Renew versus cut.** Both are single transactions on a serialized writer. A renewal committed
  first moves ``expires_at`` into the future, so the row does not match and nothing is cut. A
  renewal committed after the cut bumps ``rev`` again and the desired state becomes ``enabled``
  again; ``expiry_applied_at`` keeps the old value, so the next expiry (a different timestamp)
  matches once more. The ``<>`` also catches a date edited backwards into the past.
* **Never** for a user without an expiry (free plan), a system user, or a user that is not
  ``active`` (disabled and deleted users are already off or gone).
* **Nonstandard** expiries (an imported exact moment) are cut at that moment, not at 23:59.

The same transaction writes the audit row ``user.expired`` and queues the ``user.expired`` message
(``dedup_key = exp:{id}:{expires_at}``, see :func:`mtpanel.domain.user_notices.enqueue_expired`),
so a crash between the two cannot happen and a replay cannot duplicate either. The admin digest
reads "expired yesterday" from the users table (``outbox.collect_digest``), no extra row is needed.

The loop around it (suspension by the clock guard, sleeping) is :mod:`mtpanel.worker.expiry`.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Final

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import UserStatus
from mtpanel.db.models import Plan, User
from mtpanel.domain import audit
from mtpanel.domain.bot_identity import load_bot_link
from mtpanel.domain.user_notices import enqueue_expired, load_admin_contact
from mtpanel.i18n.ru import format_expiry_ru

__all__ = [
    "CUT_BATCH_LIMIT",
    "MAX_SLEEP_S",
    "CutReport",
    "CutUser",
    "cut_expired",
    "next_expiry_after",
    "sleep_seconds",
]

logger = logging.getLogger(__name__)

#: The loop never sleeps longer than this (design 7.4).
MAX_SLEEP_S: Final = 60
_MIN_SLEEP_S: Final = 1
#: At most this many users are marked per transaction. Each user costs a few queries (audit row,
#: message), and one write transaction holds the SQLite write lock for everybody else (the other
#: writers wait ``busy_timeout`` = 5 s). A bigger backlog is drained by the loop in consecutive
#: short transactions (it sleeps the minimum while a batch came back full); the statement is
#: idempotent, so splitting a flood cannot cut anyone twice or skip anyone.
CUT_BATCH_LIMIT: Final = 200
_ACTOR: Final = "worker"


@dataclass(frozen=True, slots=True)
class CutUser:
    """One user the cut marked: the applied expiry and the new ``rev``."""

    user_id: int
    username: str
    expires_at: int
    rev: int


@dataclass(frozen=True, slots=True)
class CutReport:
    """The result of one :func:`cut_expired` call."""

    now: int
    users: tuple[CutUser, ...] = ()
    notified: int = 0
    suppressed: int = 0
    notice_failures: int = 0
    limit: int = CUT_BATCH_LIMIT

    @property
    def full(self) -> bool:
        """The batch hit its limit, so more expired users may be waiting."""
        return len(self.users) >= self.limit

    @property
    def count(self) -> int:
        return len(self.users)


def sleep_seconds(next_expires_at: int | None, now: int, *, cap: int = MAX_SLEEP_S) -> int:
    """Seconds to sleep: until ``next_expires_at``, at most ``cap``, at least one second.

    ``None`` (nobody expires in the future) sleeps ``cap``. A next expiry that is already due
    (``<= now``) sleeps the minimum, so a backlog is drained without a busy loop.
    """
    if next_expires_at is None:
        return cap
    return max(_MIN_SLEEP_S, min(cap, next_expires_at - now))


async def next_expiry_after(session: AsyncSession, now: int) -> int | None:
    """The nearest ``expires_at`` strictly after ``now`` among active, non-system users."""
    value = await session.scalar(
        select(func.min(User.expires_at)).where(
            User.status == UserStatus.ACTIVE.value,
            User.is_system.is_(False),
            User.expires_at.is_not(None),
            User.expires_at > now,
        )
    )
    return None if value is None else int(value)


async def cut_expired(
    session: AsyncSession, now: int, *, limit: int = CUT_BATCH_LIMIT
) -> CutReport:
    """Mark expired users once and queue their audit rows and messages; the caller commits.

    At most ``limit`` users (the longest expired first) are marked per call; ``CutReport.full``
    tells the caller to come back at once for the rest. Returns the users that were marked (sorted
    by id). The caller is responsible for the suspension rules (clock guard, global pause, restore
    safe mode): this function does not check them.
    """
    if limit < 1:
        raise ValueError("limit must be positive")
    due = (
        select(User.id)
        .where(
            User.status == UserStatus.ACTIVE.value,
            User.is_system.is_(False),
            User.expires_at.is_not(None),
            User.expires_at <= now,
            (User.expiry_applied_at.is_(None)) | (User.expiry_applied_at != User.expires_at),
        )
        .order_by(User.expires_at, User.id)
        .limit(limit)
    )
    result = await session.execute(
        update(User)
        .where(
            User.id.in_(due),
            User.status == UserStatus.ACTIVE.value,
            User.is_system.is_(False),
            User.expires_at.is_not(None),
            User.expires_at <= now,
            (User.expiry_applied_at.is_(None)) | (User.expiry_applied_at != User.expires_at),
        )
        .values(rev=User.rev + 1, expiry_applied_at=User.expires_at, updated_at=now)
        .returning(User.id, User.username, User.expires_at, User.rev)
        .execution_options(synchronize_session=False)
    )
    cut = sorted(
        (
            CutUser(int(r[0]), str(r[1]), int(r[2]), int(r[3]))
            for r in result.all()
            if r[2] is not None
        ),
        key=lambda c: c.user_id,
    )
    notified = suppressed = failed = 0
    contact = await load_admin_contact(session) if cut else ""
    bot_link = await load_bot_link(session) if cut else ""
    plans: dict[int | None, Plan | None] = {}
    users = {
        u.id: u
        for u in (
            await session.scalars(
                select(User)
                .where(User.id.in_([c.user_id for c in cut]))
                .execution_options(populate_existing=True)
            )
        )
    }
    for item in cut:
        user = users.get(item.user_id)
        if user is None:  # pragma: no cover - the row was just updated in this transaction
            continue
        try:
            async with session.begin_nested():
                await audit.record(
                    session,
                    actor=_ACTOR,
                    action="user.expired",
                    entity_type="user",
                    entity_id=item.user_id,
                    summary=(
                        f"Срок пользователя «{item.username}» истёк "
                        f"({format_expiry_ru(item.expires_at)}), доступ закрывается на узлах"
                    ),
                    diff={"expires_at": item.expires_at, "rev": item.rev},
                    now=now,
                )
                created, was_suppressed = await enqueue_expired(
                    session,
                    user,
                    item.expires_at,
                    now,
                    admin_contact=contact,
                    plans=plans,
                    bot_link=bot_link,
                )
        except Exception as exc:
            # The cut is a security action; a broken audit row or message must never stop it.
            failed += 1
            logger.error("expiry: notice for user %s failed (%s)", item.user_id, type(exc).__name__)
            continue
        notified += int(created and not was_suppressed)
        suppressed += int(was_suppressed)
    return CutReport(
        now=now,
        users=tuple(cut),
        notified=notified,
        suppressed=suppressed,
        notice_failures=failed,
        limit=limit,
    )
